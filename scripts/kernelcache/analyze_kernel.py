#!/usr/bin/env python3
"""Analyze kernelcache for fuzzing-suitable target functions."""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "core"))
import unicorn_fuzz as uf

try:
    import capstone
    HAVE_CAPSTONE = True
except ImportError:
    HAVE_CAPSTONE = False

def find_function_prologues(binary_data, start_offset=0, max_matches=50):
    """Find ARM64 function prologues (stp x29, x30, [sp, #-0x10]!)"""
    # ARM64 encoding: stp x29, x30, [sp, #-0x10]! = 0xa9bf7bfd
    prologue_bytes = bytes([0xfd, 0x7b, 0xbf, 0xa9])
    
    matches = []
    offset = start_offset
    while len(matches) < max_matches and offset < len(binary_data) - 4:
        if binary_data[offset:offset+4] == prologue_bytes:
            matches.append(offset)
            offset += 4
        else:
            offset += 1
    
    return matches

def analyze_function(binary_data, file_offset, text_vaddr, func_name="unknown"):
    """Analyze function at given offset."""
    if file_offset + 128 > len(binary_data):
        return None
    
    func_bytes = binary_data[file_offset:file_offset+128]
    
    if HAVE_CAPSTONE:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        md.detail = True
        
        # Analyze prologue
        prologue_lines = []
        for i, (address, size, mnemonic, op_str) in enumerate(md.disasm_lite(func_bytes, text_vaddr + file_offset)):
            prologue_lines.append(f"  {address:#018x}:  {mnemonic:12s} {op_str}")
            if i >= 10:  # First 10 instructions
                break
        
        # Check for syscall handling patterns
        instr_text = '\n'.join(prologue_lines)
        is_likely_syscall = any(x in instr_text for x in ['mrs', 'msr', 'mov x8', 'svc'])
        
        return {
            'name': func_name,
            'offset': file_offset,
            'vaddr': text_vaddr + file_offset,
            'prologue': prologue_lines,
            'has_syscall_pattern': is_likely_syscall,
            'instr_text': instr_text,
        }
    else:
        # Fallback: just hex dump
        hex_dump = []
        for i in range(0, min(len(func_bytes), 64), 16):
            chunk = func_bytes[i:i+16]
            hex_str = ' '.join(f'{b:02x}' for b in chunk)
            hex_dump.append(f"  +{i:04x}: {hex_str}")
        
        return {
            'name': func_name,
            'offset': file_offset,
            'vaddr': text_vaddr + file_offset,
            'hex_dump': hex_dump,
        }

def main():
    if len(sys.argv) < 2:
        print("usage: analyze_kernel.py <path to kernelcache>")
        sys.exit(1)
    
    kernel_path = sys.argv[1]
    
    print(f"Loading kernelcache: {kernel_path}")
    arch, entry, segments = uf.load_target(kernel_path)
    flat_image, bounds = uf.flatten(segments)
    
    print(f"Arch: {arch}")
    print(f"Entry point: {entry:#x}")
    print(f"Segments: {len(segments)}")
    
    # Find __TEXT_EXEC segment
    text_exec_vaddr = None
    text_exec_offset = None
    
    for vaddr, size, segment_data in segments:
        # Assume __TEXT_EXEC is the largest executable segment
        if text_exec_vaddr is None:
            text_exec_vaddr = vaddr
            text_exec_offset = 0
    
    if text_exec_vaddr is None:
        print("ERROR: Could not find executable segment")
        return 1
    
    print(f"\n__TEXT_EXEC: VA={text_exec_vaddr:#x}")
    
    # Find function prologues in first 1MB
    search_size = min(0x100000, len(flat_image))
    prologues = find_function_prologues(flat_image, 0, max_matches=100)
    
    print(f"\nFound {len(prologues)} function prologues in first {search_size:#x} bytes")
    print("\n=== Top 20 Candidate Functions ===\n")
    
    for idx, offset in enumerate(prologues[:20]):
        result = analyze_function(flat_image, offset, text_exec_vaddr, f"func_{idx}")
        
        if result:
            print(f"[{idx:2d}] Offset {offset:#x} → VA {result['vaddr']:#x}")
            if 'prologue' in result:
                has_syscall = "🔵 SYSCALL PATTERN" if result['has_syscall_pattern'] else ""
                print(f"     {has_syscall}")
                for line in result['prologue'][:5]:
                    print(line)
            elif 'hex_dump' in result:
                for line in result['hex_dump'][:2]:
                    print(line)
            print()
    
    print("\n=== Recommendations ===")
    print("1. Syscall handlers (marked 🔵) are good fuzzing targets")
    print("2. Test offsets in order: pick top candidates")
    print("3. Use fallback offsets if primary doesn't work")
    print("\nSuggested order to try:")
    for idx, offset in enumerate(prologues[:10]):
        print(f"  Offset {offset:#x} (VA {text_exec_vaddr + offset:#x})")

if __name__ == "__main__":
    sys.exit(main())
