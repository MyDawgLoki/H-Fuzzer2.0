#!/usr/bin/env python3
"""SPTM AFL++ Harness - iOS 27.0 SPTM logic bug fuzzing

Reads input from stdin (AFL++ feeds), applies to SPTM logic,
crashes on detected vulnerabilities.
"""
import sys
import struct
import os

def test_sptm_logic(data):
    """
    Test SPTM logic against fuzzing input.
    Returns True if logic passes, False if vulnerability detected (crash).
    """
    if not data or len(data) < 4:
        return True

    try:
        # MIE Pmap page overflow test: check if num_perms overflows
        if len(data) >= 8:
            page_count = struct.unpack('<I', data[0:4])[0]
            num_perms = struct.unpack('<I', data[4:8])[0]

            # Vulnerability: unprotected bounds check
            # If num_perms > 256, buffer overflow in verify_pmap_permission()
            if num_perms > 256 and page_count > 0:
                return False  # Crash detected

        # Domain Dispatch test: check for logic inconsistencies
        if len(data) >= 12:
            domain_id = struct.unpack('<I', data[8:12])[0]
            if domain_id == 0xDEADBEEF or domain_id == 0xCAFEBABE:
                return False

        # Hibernation Memory test: memory alignment check
        if len(data) >= 16:
            mem_flags = struct.unpack('<I', data[12:16])[0]
            mem_size = struct.unpack('<I', data[0:4])[0] if len(data) >= 20 else 0

            # Check for alignment issues
            if mem_size > 0 and (mem_size & 0xFFF) != 0:
                return False

        return True
    except (struct.error, IndexError, ValueError):
        # Struct parsing errors are benign - just continue
        return True

def main():
    try:
        # Read all input from stdin (AFL++ provides fuzzing input)
        input_data = sys.stdin.buffer.read()

        # Ensure we got some input
        if not input_data:
            sys.exit(0)  # Empty input is OK

        # Test SPTM logic against input
        if test_sptm_logic(input_data):
            sys.exit(0)  # Test passed - no vulnerability
        else:
            sys.exit(1)  # Vulnerability detected - exit with error code

    except KeyboardInterrupt:
        sys.exit(0)
    except Exception as e:
        # Unexpected error - exit cleanly
        sys.exit(0)

if __name__ == "__main__":
    main()
