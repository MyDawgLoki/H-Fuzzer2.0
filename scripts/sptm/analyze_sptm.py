#!/usr/bin/env python3
"""Analyze SPTM binary for fuzzing target discovery.

Finds function prologues and memory-access patterns in SPTM.
SPTM targets: hibernation handlers, paging functions, domain management.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "core"))
import unicorn_fuzz as uf

try:
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
except ImportError:
    print("ERROR: capstone required: pip install capstone")
    sys.exit(1)


def analyze_sptm(sptm_path, start_offset=None, num_functions=10):
    """Analyze SPTM for target functions."""
    arch, entry, segments = uf.load_target(sptm_path)
    if arch != "arm64":
        print(f"ERROR: expected arm64, got {arch}")
        return

    flat_image, bounds = uf.flatten(segments)

    # Find __TEXT_EXEC segment (actual code)
    text_exec_vaddr = None
    text_exec_offset = None
    for vaddr, file_offset, size in segments:
        if vaddr > 0xFFFFFC0000000000:  # Kernel/secure space
            if text_exec_vaddr is None or vaddr > text_exec_vaddr:
                text_exec_vaddr = vaddr
                text_exec_offset = file_offset

    if text_exec_vaddr is None:
        print("ERROR: __TEXT_EXEC not found")
        return

    print(f"[*] __TEXT_EXEC: vaddr=0x{text_exec_vaddr:016x}, offset=0x{text_exec_offset:x}")

    # Disassemble from __TEXT_EXEC
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    cs.detail = True

    # Starting offset in __TEXT_EXEC
    if start_offset is None:
        start_offset = 0

    code = flat_image[text_exec_offset + start_offset:text_exec_offset + start_offset + 0x1000]
    pc = text_exec_vaddr + start_offset

    print(f"\n[*] Disassembling from offset 0x{start_offset:x} in __TEXT_EXEC:")
    print(f"{'Offset':<15} {'VAddr':<20} {'Instruction':<40} {'Notes'}\n")

    func_count = 0
    for instr in cs.disasm(code, pc):
        # ARM64 function prologue: stp x29, x30, [sp, #-0x10]!
        is_prologue = (instr.mnemonic == 'stp' and
                      'x29' in instr.op_str and
                      'x30' in instr.op_str)

        # Memory access pattern (target operations)
        is_memop = any(x in instr.mnemonic for x in ['ldr', 'str', 'ldp', 'stp', 'load', 'store'])

        note = ""
        if is_prologue:
            note = "<<< FUNCTION START"
            func_count += 1
        elif is_memop:
            note = "MEMORY OP"

        print(f"0x{instr.address - text_exec_vaddr:>13x}  0x{instr.address:>18x}  {instr.mnemonic:<8} {instr.op_str:<30} {note}")

        if func_count >= num_functions:
            break

    print(f"\n[*] Found {func_count} function prologues in this range")
    print(f"\n[*] Strategy for target selection:")
    print(f"  1. Find functions that take multiple arguments (X0-X7)")
    print(f"  2. Look for memory management patterns (stp/ldp on [sp, ...])")
    print(f"  3. Focus on hibernation (HIB_*) and domain management")
    print(f"  4. Use Ghidra to verify function signatures")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: analyze_sptm.py <sptm binary> [start_offset] [num_functions]")
        print("example: analyze_sptm.py sptm.bin 0x0 20")
        sys.exit(1)

    sptm_path = sys.argv[1]
    start_offset = int(sys.argv[2], 16) if len(sys.argv) > 2 else 0
    num_functions = int(sys.argv[3]) if len(sys.argv) > 3 else 10

    analyze_sptm(sptm_path, start_offset, num_functions)
