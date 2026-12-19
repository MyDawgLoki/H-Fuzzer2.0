#!/usr/bin/env python3
"""LZFSE-based IM4P extraction for Apple firmware."""
import sys
import struct
from pathlib import Path

try:
    import lzfse
    HAS_LZFSE = True
except ImportError:
    HAS_LZFSE = False

def find_lzfse_frames(data):
    """Find all LZFSE frame headers in data."""
    frames = []
    magic = b'bvxn'  # LZFSE frame header
    offset = 0
    while True:
        pos = data.find(magic, offset)
        if pos == -1:
            break
        frames.append(pos)
        offset = pos + 1
    return frames

def try_lzfse_decompress(data, start_offset=0):
    """Try LZFSE decompression from offset."""
    if not HAS_LZFSE:
        return None
    try:
        return lzfse.decompress(data[start_offset:])
    except Exception:
        return None

def extract_via_lzfse(im4p_path, output_path):
    """Try LZFSE extraction."""
    with open(im4p_path, 'rb') as f:
        data = f.read()

    print(f"[*] File: {Path(im4p_path).name}")
    print(f"[*] Size: {len(data)} bytes ({len(data)/1024/1024:.1f} MB)")
    print()

    # Strategy 1: Find and decompress LZFSE frames
    if HAS_LZFSE:
        print("[*] Strategy 1: Searching for LZFSE frames...")
        frames = find_lzfse_frames(data)
        if frames:
            print(f"    Found {len(frames)} LZFSE frame(s)")
            for i, frame_offset in enumerate(frames[:5]):  # Try first 5
                print(f"    Frame {i+1} at offset 0x{frame_offset:x}")
                try:
                    decompressed = lzfse.decompress(data[frame_offset:])
                    if b'\xfe\xed\xfa\x0f' in decompressed or b'\xfe\xed\xfa\xcf' in decompressed:
                        mach_magic = b'\xfe\xed\xfa\x0f' if b'\xfe\xed\xfa\x0f' in decompressed else b'\xfe\xed\xfa\xcf'
                        mach_offset = decompressed.find(mach_magic)
                        binary = decompressed[mach_offset:]
                        with open(output_path, 'wb') as f:
                            f.write(binary)
                        print(f"[✓] LZFSE extraction successful!")
                        print(f"    Decompressed: {len(decompressed)} bytes")
                        print(f"    Mach-O offset in decompressed: 0x{mach_offset:x}")
                        print(f"    Extracted: {len(binary)} bytes")
                        return True
                except Exception as e:
                    pass
        else:
            print("    No LZFSE frames found")
    else:
        print("[-] lzfse module not installed. Install with: pip install lzfse")
        print("    Or try: pip install pyliblzfse")
        return False

    # Strategy 2: Try decompressing from common offsets
    print("[*] Strategy 2: Trying common offsets...")
    for offset in [0x0, 0x100, 0x200, 0x400, 0x1000, 0x4000]:
        if offset >= len(data):
            continue
        result = try_lzfse_decompress(data, offset)
        if result and (b'\xfe\xed\xfa\x0f' in result or b'\xfe\xed\xfa\xcf' in result):
            mach_magic = b'\xfe\xed\xfa\x0f' if b'\xfe\xed\xfa\x0f' in result else b'\xfe\xed\xfa\xcf'
            mach_offset = result.find(mach_magic)
            binary = result[mach_offset:]
            with open(output_path, 'wb') as f:
                f.write(binary)
            print(f"[✓] LZFSE extraction from offset 0x{offset:x} successful!")
            print(f"    Extracted: {len(binary)} bytes")
            return True

    print("[-] LZFSE extraction failed")
    return False

def main():
    if len(sys.argv) < 2:
        print("Usage: python lzfse_im4p_extract.py <im4p_file> [output_file]")
        sys.exit(1)

    im4p_path = sys.argv[1]
    output_path = sys.argv[2] if len(sys.argv) > 2 else im4p_path.replace('.im4p', '.bin')

    print("=" * 70)
    print("LZFSE-BASED IM4P EXTRACTION")
    print("=" * 70)
    print()

    if not Path(im4p_path).exists():
        print(f"[-] File not found: {im4p_path}")
        sys.exit(1)

    if extract_via_lzfse(im4p_path, output_path):
        print()
        print(f"[✓] Binary saved to: {output_path}")

        # Verify
        with open(output_path, 'rb') as f:
            header = f.read(32)
            magic = struct.unpack('<I', header[0:4])[0]
            print()
            print("    Mach-O Header:")
            print(f"      Magic: 0x{magic:08x}")
            if magic == 0xfeedfa0f:
                print(f"      Type: 64-bit ARM64")
            elif magic == 0xfeedfacf:
                print(f"      Type: 32-bit ARM")
        sys.exit(0)
    else:
        print()
        print("[-] Extraction failed")
        sys.exit(1)

if __name__ == '__main__':
    main()
