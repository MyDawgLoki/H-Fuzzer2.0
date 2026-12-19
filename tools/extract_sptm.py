#!/usr/bin/env python3
"""Extract and decompress SPTM from im4p using JBJF tools."""

import sys
from pathlib import Path

# Add tools to path
tools_dir = Path(__file__).parent / "ipsw_extract"
sys.path.insert(0, str(tools_dir))

from ipswlib import im4p_payload, decompress

def extract_sptm(im4p_path: str, output_path: str):
    """Extract SPTM binary from im4p container."""
    print(f"📦 Extracting SPTM from: {im4p_path}")

    with open(im4p_path, "rb") as f:
        im4p_data = f.read()

    print(f"   IM4P size: {len(im4p_data)} bytes")

    # Extract payload from IM4P container
    payload = im4p_payload(im4p_data)
    print(f"   Payload size: {len(payload)} bytes")

    # Decompress (handles LZFSE, gzip, or raw)
    try:
        binary = decompress(payload)
        print(f"   Decompressed size: {len(binary)} bytes")
    except Exception as e:
        print(f"❌ Decompression failed: {e}")
        return False

    # Write to output
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with open(output_path, "wb") as f:
        f.write(binary)

    print(f"✅ Extracted to: {output_path}")
    print(f"   Size: {len(binary)} bytes ({len(binary) / (1024*1024):.2f} MB)")
    return True

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: extract_sptm.py <sptm.im4p> <output.bin>")
        sys.exit(1)

    im4p_path = sys.argv[1]
    output_path = sys.argv[2]

    if not Path(im4p_path).exists():
        print(f"❌ File not found: {im4p_path}")
        sys.exit(1)

    success = extract_sptm(im4p_path, output_path)
    sys.exit(0 if success else 1)
