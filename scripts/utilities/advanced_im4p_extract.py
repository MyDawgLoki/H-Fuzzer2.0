#!/usr/bin/env python3
"""Advanced IM4P extraction using multiple strategies."""
import sys
import struct
import zlib
from pathlib import Path

def analyze_and_extract(im4p_path, output_path):
    """Try multiple extraction strategies."""

    with open(im4p_path, 'rb') as f:
        data = f.read()

    print(f"[*] File: {Path(im4p_path).name}")
    print(f"[*] Size: {len(data)} bytes ({len(data)/1024/1024:.1f} MB)")
    print()

    # Strategy 1: Look for IM4P header structure
    print("[*] Strategy 1: Parsing IM4P structure...")
    im4p_offset = data.find(b'IM4P')
    if im4p_offset != -1:
        print(f"    Found IM4P magic at offset 0x{im4p_offset:x}")
        # IM4P is typically: [4 bytes size][4 bytes 'IM4P'][rest is payload]
        try:
            # Try to extract from IM4P marker onwards
            payload = data[im4p_offset+4:]  # Skip 'IM4P' marker
            # Look for Mach-O in this region
            mach_offset = payload.find(b'\xfe\xed\xfa\x0f')
            if mach_offset != -1:
                print(f"    Found Mach-O at offset 0x{im4p_offset + 4 + mach_offset:x}")
                binary = payload[mach_offset:]
                with open(output_path, 'wb') as f:
                    f.write(binary)
                print(f"[✓] Extracted {len(binary)} bytes")
                return True
        except Exception as e:
            print(f"    Failed: {e}")

    # Strategy 2: Try DEFLATE decompression from various offsets
    print("[*] Strategy 2: DEFLATE decompression...")
    for start_offset in range(0, min(len(data), 10000), 100):
        try:
            # Try raw DEFLATE (no zlib header)
            decompressed = zlib.decompress(data[start_offset:], wbits=-zlib.MAX_WBITS)

            # Look for Mach-O in decompressed data
            if b'\xfe\xed\xfa\x0f' in decompressed:
                mach_offset = decompressed.find(b'\xfe\xed\xfa\x0f')
                binary = decompressed[mach_offset:]
                with open(output_path, 'wb') as f:
                    f.write(binary)
                print(f"[✓] DEFLATE decompression successful!")
                print(f"    Offset: 0x{start_offset:x}")
                print(f"    Extracted: {len(binary)} bytes")
                return True
        except zlib.error:
            pass
        except Exception:
            pass

    # Strategy 3: Look for Mach-O magic directly
    print("[*] Strategy 3: Direct Mach-O search...")

    # 64-bit Mach-O little-endian
    mach_magic_64 = b'\xfe\xed\xfa\x0f'
    # 32-bit Mach-O little-endian
    mach_magic_32 = b'\xfe\xed\xfa\xcf'

    for magic, bits in [(mach_magic_64, 64), (mach_magic_32, 32)]:
        offset = data.find(magic)
        if offset != -1:
            print(f"    Found {bits}-bit Mach-O at offset 0x{offset:x}")
            # Extract from magic onwards
            binary = data[offset:]
            with open(output_path, 'wb') as f:
                f.write(binary)
            print(f"[✓] Extracted {len(binary)} bytes")
            return True

    # Strategy 4: Try multiple zlib headers
    print("[*] Strategy 4: Trying all zlib headers...")
    zlib_headers = [
        (0x78, 0x01),  # No compression
        (0x78, 0x5e),  # Fast compression
        (0x78, 0x9c),  # Default compression
        (0x78, 0xda),  # Best compression
    ]

    for i in range(len(data) - 1):
        for high, low in zlib_headers:
            if data[i] == high and data[i+1] == low:
                try:
                    decompressed = zlib.decompress(data[i:])
                    if b'\xfe\xed\xfa\x0f' in decompressed:
                        mach_offset = decompressed.find(b'\xfe\xed\xfa\x0f')
                        binary = decompressed[mach_offset:]
                        with open(output_path, 'wb') as f:
                            f.write(binary)
                        print(f"[✓] Zlib decompression successful!")
                        print(f"    Header: 0x{high:02x}{low:02x} at offset 0x{i:x}")
                        print(f"    Extracted: {len(binary)} bytes")
                        return True
                except zlib.error:
                    pass
                except Exception:
                    pass

    # Strategy 5: Try XOR with common bytes
    print("[*] Strategy 5: XOR decryption...")
    for xor_byte in range(0, 256, 17):  # Sample 15 bytes
        xored = bytes([b ^ xor_byte for b in data[:100000]])
        if b'\xfe\xed\xfa\x0f' in xored:
            print(f"    Found Mach-O pattern with XOR 0x{xor_byte:02x}")
            full_xored = bytes([b ^ xor_byte for b in data])
            offset = full_xored.find(b'\xfe\xed\xfa\x0f')
            binary = full_xored[offset:]
            with open(output_path, 'wb') as f:
                f.write(binary)
            print(f"[✓] XOR extraction successful!")
            print(f"    Extracted: {len(binary)} bytes")
            return True

    print("[-] All extraction strategies failed")
    return False

def main():
    if len(sys.argv) < 2:
        print("Usage: python advanced_im4p_extract.py <im4p_file> [output_file]")
        sys.exit(1)

    im4p_path = sys.argv[1]
    output_path = sys.argv[2] if len(sys.argv) > 2 else im4p_path.replace('.im4p', '.bin')

    print("=" * 70)
    print("ADVANCED IM4P EXTRACTION")
    print("=" * 70)
    print()

    if not Path(im4p_path).exists():
        print(f"[-] File not found: {im4p_path}")
        sys.exit(1)

    if analyze_and_extract(im4p_path, output_path):
        print()
        print(f"[✓] Binary saved to: {output_path}")

        # Verify extraction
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
        print("[-] Extraction failed - im4p may use proprietary Apple encryption")
        print("[*] Use Ghidra GUI instead:")
        print("    1. File → Open → <im4p_file>")
        print("    2. Wait for analysis (~5 min)")
        print("    3. File → Export Program (Mach-O)")
        sys.exit(1)

if __name__ == '__main__':
    main()
