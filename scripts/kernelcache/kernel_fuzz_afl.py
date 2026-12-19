#!/usr/bin/env python3
"""unicornafl harness for iOS kernelcache fuzzing.

Targets kernel functions via syscall emulation and direct function calls.
Parses binary sequences encoding syscalls and kernel operations.

Run under AFL++ as:
    afl-fuzz -U -m none -i <seeds> -o <out> -V <seconds> -- \
        python3 kernel_fuzz_afl.py <path to kernelcache> @@
"""
import struct
from struct import unpack
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "core"))
import unicorn_fuzz as uf
import shared_cache as sc
import pac_strip as ps

from unicornafl import Uc, UC_ARCH_ARM64, UC_MODE_ARM, uc_afl_fuzz
from unicorn.arm64_const import (UC_ARM64_REG_LR, UC_ARM64_REG_PC,
                                  UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X1,
                                  UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X8,
                                  UC_CPU_ARM64_MAX)

# Sentinel
SENTINEL_LR = 0xDEAD0000

# Memory layout
SCRATCH_BASE = 0x70000000
INPUT_ADDR = SCRATCH_BASE
TEMP_ADDR = SCRATCH_BASE + 0x1000
STACK_ADDR = SCRATCH_BASE + 0x10000
STACK_SIZE = 0x10000


def parse_syscall_from_seed(data):
    """Parse first syscall from seed data."""
    if len(data) < 17:
        return None, None, None
    syscall_num, arg0, arg1 = struct.unpack_from('<BQQ', data, 0)
    return syscall_num, arg0, arg1


def main():
    if len(sys.argv) < 3:
        print("usage: kernel_fuzz_afl.py <path to kernelcache> <input file>")
        return 1
    kernel_path, input_file = sys.argv[1], sys.argv[2]

    arch, entry, segments = uf.load_target(kernel_path)
    if arch != "arm64":
        print(f"ERROR: expected arm64, got {arch}")
        return 1
    flat_image, bounds = uf.flatten(segments)

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
    uf.map_segments(uc, segments, bounds, flat_image)
    uc.mem_map(SCRATCH_BASE, STACK_ADDR + STACK_SIZE - SCRATCH_BASE)

    # Install shared cache lazy mapper and PAC-strip hook
    cache_main = Path(kernel_path).resolve().parent.parent / "dyld_shared_cache" / "dyld_shared_cache_arm64e"
    if cache_main.is_file():
        index = sc.build_region_index(cache_main)
        try:
            sc.install_lazy_mapper(uc, index, verbose=False)
        except Exception as e:
            print(f"WARNING: failed to install lazy mapper: {e}", file=sys.stderr)
        try:
            ps.install_pac_strip_hook(uc, verbose=False)
        except Exception as e:
            print(f"WARNING: failed to install PAC-strip hook: {e}", file=sys.stderr)

    # For kernelcache: find __TEXT_EXEC segment and use safe offset
    # __TEXT_EXEC contains actual kernel code (not initialization)
    text_exec_vaddr = None
    for vaddr, _, _ in segments:
        # __TEXT_EXEC is typically around 0xFFFFFE000AB44000
        # Look for high kernel addresses
        if vaddr > 0xFFFFFC0000000000:  # Kernel space
            if text_exec_vaddr is None or vaddr > text_exec_vaddr:
                text_exec_vaddr = vaddr

    if text_exec_vaddr is None:
        print("ERROR: could not find __TEXT_EXEC segment")
        return 1

    # Syscall handler offsets - from grokbot's kernelcache analysis (iOS 27.0.0)
    # Base formula: handler_vaddr = 0xfffffe0007004000 + file_offset
    # PRIMARY: ptrace (syscall #26) - 4 args, memory introspection (good for corruption)
    # Fallbacks: read, write, recvfrom (various arg counts for testing)
    syscall_offsets = [
        0x4131594,   # ptrace (syscall #26): int ptrace(int req, pid_t pid, caddr_t addr, int data)
        0x4138234,   # read (syscall #3): ssize_t read(int fd, void *buf, size_t nbyte)
        0x4138ea8,   # write (syscall #4): ssize_t write(int fd, const void *buf, size_t nbyte)
        0x417aa28,   # recvfrom (syscall #29): int recvfrom(..., 6 args)
        0x4103a8c,   # kill (syscall #37): int kill(pid_t pid, int sig)
    ]

    # Use first offset (replace with actual from Ghidra analysis)
    target_offset = syscall_offsets[0]
    target_handler = text_exec_vaddr + target_offset

    if len(sys.argv) > 3:
        # Allow overriding offset: kernel_fuzz_afl.py <path> <input> <offset>
        try:
            target_offset = int(sys.argv[3], 16)
            target_handler = text_exec_vaddr + target_offset
        except ValueError:
            pass

    def place_input_callback(uc, input_bytes, persistent_round, data):
        # Convert to bytes if needed (unicornafl may pass ctypes array)
        input_bytes = bytes(input_bytes)
        if len(input_bytes) > 4096:
            return False

        # Kernel syscall handlers typically expect 4-6 arguments in X0-X7
        # Same 4-register wrapper pattern as CoreGraphics/ImageIO
        input_padded = input_bytes.ljust(32, b'\x00')

        # Extract 4 64-bit values from input
        x0 = unpack("<Q", input_padded[0:8])[0]
        x1 = unpack("<Q", input_padded[8:16])[0]
        x2 = unpack("<Q", input_padded[16:24])[0]
        x3 = unpack("<Q", input_padded[24:32])[0]

        # Set ARM64 argument registers
        uc.reg_write(UC_ARM64_REG_X0, x0)
        uc.reg_write(UC_ARM64_REG_X1, x1)
        uc.reg_write(UC_ARM64_REG_X2, x2)
        uc.reg_write(UC_ARM64_REG_X3, x3)

        # For syscall handlers, X8 may contain syscall number
        # Extract from input if available (byte 32 onwards)
        if len(input_bytes) >= 33:
            x8 = input_bytes[32]
        else:
            x8 = 0
        uc.reg_write(UC_ARM64_REG_X8, x8)

        # Set up stack and jump to kernel syscall handler
        uc.reg_write(UC_ARM64_REG_SP, STACK_ADDR + STACK_SIZE - 0x100)
        uc.reg_write(UC_ARM64_REG_LR, SENTINEL_LR)
        uc.reg_write(UC_ARM64_REG_PC, target_handler)
        return True

    uc_afl_fuzz(
        uc=uc,
        input_file=input_file,
        place_input_callback=place_input_callback,
        exits=[SENTINEL_LR],
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
