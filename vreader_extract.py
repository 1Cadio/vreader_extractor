import argparse
import base64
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
# Key block from VTech's GPL firmware release (Loader/UniqueKey.bin). Its shared
# key decrypts cartridge books and the system menu on every V.Reader.
BUILTIN_KEY = base64.b64decode(
    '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'
    '/A=='
)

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
    ap.add_argument('--key', help='use a different key file instead of the built-in one')
    ap.add_argument('--swf-only', action='store_true', help='write only .swf files (books also need their .flv/.var files to play)')
    a = ap.parse_args()

    with open(a.input, 'rb') as f:
        d = f.read()
    out = a.output or os.path.splitext(a.input)[0]
    keyblock = BUILTIN_KEY
    if a.key:
        with open(a.key, 'rb') as f:
            keyblock = f.read()
        if len(keyblock) < 16352:
            sys.exit(f'{a.key} is too small to be a V.Reader key block')

    def need_key():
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
