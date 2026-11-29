import argparse
import os
import struct
import sys

# ---------------------------------------------------------------- AES-128 (decrypt only)
def _xt(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1

def _mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xt(a)
        b >>= 1
    return r

def _make_sbox():
    sbox = [0] * 256
    p = q = 1
    while True:
        p = (p ^ _xt(p)) & 0xFF
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q ^ ((q << 1 | q >> 7) & 0xFF) ^ ((q << 2 | q >> 6) & 0xFF) ^ ((q << 3 | q >> 5) & 0xFF) ^ ((q << 4 | q >> 4) & 0xFF)
        sbox[p] = x ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox

SBOX = _make_sbox()
INV = [0] * 256
for _i, _v in enumerate(SBOX):
    INV[_v] = _i

def _expand(key):
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    rc = 1
    for i in range(4, 44):
        t = w[i - 1][:]
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= rc
            rc = _xt(rc)
        w.append([a ^ b for a, b in zip(w[i - 4], t)])
    return [sum(w[r * 4:r * 4 + 4], []) for r in range(11)]

def _dec_block(rk, blk):
    s = [a ^ b for a, b in zip(blk, rk[10])]
    for r in range(9, -1, -1):
        s = [s[((col - row) % 4) * 4 + row] for col in range(4) for row in range(4)]  # inverse ShiftRows
        s = [INV[b] for b in s]
        s = [a ^ b for a, b in zip(s, rk[r])]
        if r:
            n = []
            for c in range(4):
                a = s[c * 4:c * 4 + 4]
                n += [_mul(a[0], 14) ^ _mul(a[1], 11) ^ _mul(a[2], 13) ^ _mul(a[3], 9),
                      _mul(a[0], 9) ^ _mul(a[1], 14) ^ _mul(a[2], 11) ^ _mul(a[3], 13),
                      _mul(a[0], 13) ^ _mul(a[1], 9) ^ _mul(a[2], 14) ^ _mul(a[3], 11),
                      _mul(a[0], 11) ^ _mul(a[1], 13) ^ _mul(a[2], 9) ^ _mul(a[3], 14)]
            s = n
    return bytes(s)

def _cbc1(key, iv, blk):
    return bytes(a ^ b for a, b in zip(_dec_block(_expand(key), blk), iv))

assert _dec_block(_expand(bytes(range(16))), bytes.fromhex('69c4e0d86a7b0430d8cdb78070b4c55a')) == \
    bytes.fromhex('00112233445566778899aabbccddeeff'), 'AES self-test failed'

# ---------------------------------------------------------------- VTech FLiP packages
IV = bytes([185, 30, 165, 60, 159, 134, 75, 79, 194, 228, 43, 88, 151, 154, 71, 220])

def is_package(d):
    return d[:6] == b'VTFlip'

def decrypt_package(d, keyblock):
    """VTFlip package -> plain FAT image (as done by the firmware's lmaid)."""
    typ = d[6]
    off = struct.unpack_from('<I', d, 13)[0]
    dki = struct.unpack_from('<H', d, 33)[0]
    encsig, pay, etab = d[17:33], d[35:51], d[52:564]
    if typ in (0, 1):       # shared ("common") key: books and the system menu
        com = keyblock[44:60]
        disc = _cbc1(com, IV, keyblock[60 + dki * 16:76 + dki * 16])
        sig = _cbc1(com, IV, encsig)
    else:                   # per-unit key: content tied to one V.Reader
        disc = _cbc1(keyblock[28:44], IV, pay)
        sig = _cbc1(keyblock[28:44], IV, encsig)
    if not sig.startswith(b'VTech FLiP'):
        raise ValueError('wrong key for this package (it may be tied to another V.Reader)')
    if off % 512:
        raise ValueError('unexpected package layout')
    tab = b''.join(_cbc1(disc, IV, etab[i * 16:i * 16 + 16]) for i in range(32))
    tabint = int.from_bytes(tab, 'little')
    img = bytearray(d[off:])
    first = off // 512
    for sec in range(len(img) // 512):
        seed = (first + sec).to_bytes(4, 'little') * 128
        key = tabint ^ int.from_bytes(seed, 'little')
        b = sec * 512
        img[b:b + 512] = (int.from_bytes(img[b:b + 512], 'little') ^ key).to_bytes(512, 'little')
    return bytes(img)

# ---------------------------------------------------------------- cartridge dumps / FAT
def is_fat(d):
    return len(d) >= 512 and d[510:512] == b'\x55\xaa' and d[54:59] in (b'FAT16', b'FAT12')

def strip_spare(d):
    """Raw dump with 16 spare bytes after every 512-byte page -> plain image."""
    out = bytearray()
    for p in range(len(d) // 528):
        out += d[p * 528:p * 528 + 512]
    return bytes(out)

def is_raw_dump(d):
    """FAT boot sector first, and the FAT (which starts with the media byte)
    at 528 instead of 512 because of the 16 spare bytes in between."""
    if len(d) % 528 or not is_fat(d[:512]):
        return False
    media = d[21]
    return len(d) % 512 != 0 or (d[528] == media and d[512] != media)

def _safe(name):
    name = name.replace('/', '_').replace('\\', '_').strip()
    return '_' if name in ('', '.', '..') else name

def fat_files(img):
    """Yield (path_parts, data) for every file in a FAT12/16 image."""
    bps, spc, rsv, nfat, nroot = struct.unpack_from('<HBHBH', img, 11)
    spf = struct.unpack_from('<H', img, 22)[0]
    total = struct.unpack_from('<H', img, 19)[0] or struct.unpack_from('<I', img, 32)[0]
    fat = rsv * bps
    root = fat + nfat * spf * bps
    data = root + nroot * 32
    cs = spc * bps
    fat12 = (total - data // bps) // spc < 4085

    def nxt(c):
        if fat12:
            w = struct.unpack_from('<H', img, fat + c * 3 // 2)[0]
            c = w >> 4 if c & 1 else w & 0xFFF
            return c if c < 0xFF8 else None
        c = struct.unpack_from('<H', img, fat + c * 2)[0]
        return c if c < 0xFFF8 else None

    def read(c, size=None):
        parts, seen = [], set()
        while c is not None and c >= 2 and c not in seen:
            seen.add(c)
            parts.append(img[data + (c - 2) * cs:data + (c - 1) * cs])
            c = nxt(c)
        b = b''.join(parts)
        return b if size is None else b[:size]

    def entries(buf):
        lfn = []
        for i in range(0, len(buf) - 31, 32):
            e = buf[i:i + 32]
            if e[0] == 0:
                break
            if e[0] == 0xE5:
                lfn = []
                continue
            if e[11] == 0x0F:
                lfn.insert(0, (e[1:11] + e[14:26] + e[28:32]).decode('utf-16le', 'ignore').split('\0')[0])
                continue
            if lfn:
                name = ''.join(lfn)
            else:
                ext = e[8:11].decode('latin1').rstrip()
                name = e[0:8].decode('latin1').rstrip() + ('.' + ext if ext else '')
            lfn = []
            if e[11] & 8:       # volume label
                continue
            yield name, bool(e[11] & 0x10), struct.unpack_from('<H', e, 26)[0], struct.unpack_from('<I', e, 28)[0]

    def walk(buf, parts, depth):
        if depth > 32:
            return
        for name, isdir, c, size in entries(buf):
            if name in ('.', '..'):
                continue
            if isdir:
                yield from walk(read(c), parts + [_safe(name)], depth + 1)
            else:
                yield parts + [_safe(name)], read(c, size)

    yield from walk(img[root:data], [], 0)

# ---------------------------------------------------------------- main
def find_key(arg):
    if arg:
        return arg
    here = os.path.dirname(os.path.abspath(__file__))
    for base in (os.getcwd(), here, os.path.dirname(here)):
        for rel in (('UniqueKey.bin',), ('firmware', 'Loader', 'UniqueKey.bin'), ('vreader_data', 'key.bin')):
            p = os.path.join(base, *rel)
            if os.path.isfile(p):
                return p
    return None

def write_files(files, outdir, swf_only, stats):
    for parts, data in files:
        if swf_only and not parts[-1].lower().endswith('.swf'):
            continue
        p = os.path.join(outdir, *parts)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'wb') as f:
            f.write(data)
        stats['files'] += 1
        if parts[-1].lower().endswith('.swf'):
            stats['swf'] += 1

def extract_package(d, name, outdir, keyblock, swf_only, stats):
    print(f'  decrypting {name} ({len(d) / 1e6:.1f} MB)...')
    img = decrypt_package(d, keyblock)
    write_files(fat_files(img), outdir, swf_only, stats)

def main():
    ap = argparse.ArgumentParser(description='Extract SWF files from V.Reader cartridge dumps and .bin packages.')
    ap.add_argument('input', help='cartridge dump, FAT image, or VTFlip package (.bin)')
    ap.add_argument('-o', '--output', help='output folder (default: INPUT name without .bin)')
    ap.add_argument('--key', help='firmware key block (Loader/UniqueKey.bin or vreader_data/key.bin)')
    ap.add_argument('--swf-only', action='store_true', help='write only .swf files (books also need their .flv/.var files to play)')
    a = ap.parse_args()

    with open(a.input, 'rb') as f:
        d = f.read()
    out = a.output or os.path.splitext(a.input)[0]
    keyf = find_key(a.key)
    keyblock = None
    if keyf:
        with open(keyf, 'rb') as f:
            keyblock = f.read()
        if len(keyblock) < 16352:
            sys.exit(f'{keyf} is too small to be a V.Reader key block')

    def need_key():
        if keyblock is None:
            sys.exit('Key not found. Pass --key path\\to\\UniqueKey.bin (from the firmware folder) or vreader_data\\key.bin')
        return keyblock

    stats = {'files': 0, 'swf': 0}
    if is_package(d):
        print(f'{a.input}: encrypted VTech package')
        extract_package(d, os.path.basename(a.input), out, need_key(), a.swf_only, stats)
    else:
        if is_raw_dump(d):
            print(f'{a.input}: raw cartridge dump, removing spare bytes')
            d = strip_spare(d)
        if not is_fat(d):
            sys.exit('Not a V.Reader cartridge dump, FAT image, or VTFlip package.')
        print(f'{a.input}: cartridge file system')
        for parts, data in fat_files(d):
            rel = '/'.join(parts)
            if is_package(data):
                sub = os.path.join(out, *parts[:-1], os.path.splitext(parts[-1])[0])
                extract_package(data, rel, sub, need_key(), a.swf_only, stats)
            elif not a.swf_only or rel.lower().endswith('.swf'):
                write_files([(parts, data)], out, a.swf_only, stats)
    print(f'Done: {stats["swf"]} SWF files ({stats["files"]} files total) in {out}')

if __name__ == '__main__':
    main()
