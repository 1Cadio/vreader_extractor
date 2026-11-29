# V.Reader Extract

Extracts the Flash (.swf) files from VTech V.Reader cartridge dumps and `.bin` packages.

## Requirements
- Python 3 (no extra packages)
- The V.Reader key file `UniqueKey.bin` (from the `firmware/Loader` folder of VTech's GPL firmware release)

## How to use
1. Put `vreader_extract.py` and `UniqueKey.bin` in the same folder.
2. Open a terminal in that folder and run:
   ```
   python vreader_extract.py "path/to/your_file.bin"
   ```
3. The files appear in a new folder next to your `.bin`, with the same name.

## Accepted files
- Raw cartridge dumps (e.g. 69,206,016 bytes)
- Plain cartridge disk images
- Single packages like `Title*.bin` or `SystemMenu.bin`

## Options
- `-o FOLDER`: choose the output folder
- `--swf-only`: only save .swf files (books also need their .flv and .var files to play)
- `--key FILE`: use a key file from somewhere else

Only use this with cartridges you own. Not affiliated with or endorsed by VTech.
