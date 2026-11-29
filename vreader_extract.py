# vreader_extract

Extracts the Flash (.swf) files from VTech V.Reader cartridge dumps and `.bin` packages.

## Requirements
- Python 3 (no extra packages)

## How to use
1. Download `vreader_extract.py`.
2. Open a terminal in the folder where you saved it and run:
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
- `--key FILE`: use a different key file instead of the built-in one

Only use this with cartridges you own. Not affiliated with or endorsed by VTech.
