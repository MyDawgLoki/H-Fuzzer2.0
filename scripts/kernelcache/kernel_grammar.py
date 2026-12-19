"""Grammar-based syscall and kernel function fuzzer seed generator.

Produces syscall invocation sequences with boundary-pushing arguments:
syscall numbers, integer arguments (PIDs, FDs, flags), pointers, and timespecs.
Targets kernel boundaries: system calls, exception handlers, trap handlers.

Usage:
    python kernel_grammar.py <output dir> [--count N] [--seed S]
"""
import argparse
import random
import struct
import sys
from pathlib import Path

# Common iOS/Darwin syscall numbers (approximate ARM64 ABI)
SYSCALLS = [
    1,      # exit
    4,      # write
    5,      # open
    6,      # close
    13,     # sigaction
    20,     # getpid
    33,     # access
    42,     # sigprocmask
    47,     # sigpending
    48,     # sigaltstack
    114,    # fcntl
    139,    # setsockopt
    147,    # getpeername
    199,    # fsync
    220,    # semget
    221,    # semop
]

EXTREME_INTS = [
    0, -1, 1, 2, 3, -2,
    0xFF, 0xFFFF, 0xFFFFFFFF, 0x7FFFFFFF, 0x80000000,
    1 << 16, 1 << 20, 1 << 31,
]


def rand_int(rng, bits=64, extreme_rate=0.3):
    """Generate a boundary-pushing integer."""
    if rng.random() < extreme_rate:
        val = rng.choice(EXTREME_INTS)
    else:
        val = rng.randint(0, (1 << bits) - 1)
    return val & ((1 << bits) - 1)


def rand_pointer(rng):
    """Generate a boundary-pushing pointer value."""
    choices = [
        0x0,            # NULL
        0x1,            # low address
        0xFFFFFFFF,     # max 32-bit
        0x100000000,    # 64-bit boundary
        rng.randint(0x40000000, 0x50000000),  # typical user space
        rng.randint(0xFFFFFF0000000000, 0xFFFFFFFFFFFFFFFF),  # kernel space
    ]
    return rng.choice(choices)


def gen_syscall_simple(rng):
    """Generate a simple syscall: number + 2 args."""
    syscall_num = rng.choice(SYSCALLS)
    arg0 = rand_int(rng, 64) & 0xFFFFFFFFFFFFFFFF
    arg1 = rand_int(rng, 64) & 0xFFFFFFFFFFFFFFFF
    return struct.pack('<BQQ', syscall_num & 0xFF, arg0, arg1)


def gen_syscall_with_ptr(rng):
    """Generate a syscall with a pointer argument."""
    syscall_num = rng.choice(SYSCALLS)
    arg0 = rand_int(rng, 64)
    ptr = rand_pointer(rng) & 0xFFFFFFFFFFFFFFFF
    return struct.pack('<BQQ', syscall_num & 0xFF, arg0, ptr)


def gen_syscall_with_struct(rng):
    """Generate a syscall with a struct-like argument (fake timespec, etc)."""
    syscall_num = rng.choice(SYSCALLS)
    # Encode as: syscall | tv_sec | tv_nsec
    tv_sec = rand_int(rng, 64)
    tv_nsec = rand_int(rng, 64)
    return struct.pack('<BQQ', syscall_num & 0xFF, tv_sec & 0xFFFFFFFFFFFFFFFF, tv_nsec & 0xFFFFFFFFFFFFFFFF)


def gen_exception_vector(rng):
    """Generate fake exception/trap vector entry with boundary values."""
    # Format: exception type (1B) + registers dump (8×8B for x0-x7)
    exc_type = rng.choice([0x00, 0x01, 0x04, 0x05, 0x08, 0x0C, 0x11, 0x14])
    regs = b''.join(struct.pack('<Q', rand_int(rng, 64) & 0xFFFFFFFFFFFFFFFF) for _ in range(8))
    return struct.pack('B', exc_type) + regs


def gen_signal_handler_input(rng):
    """Generate signal delivery context with boundary values."""
    sig_num = rng.choice([4, 5, 6, 8, 9, 11, 13, 14, 15])  # SIGILL, SIGTRAP, etc.
    # Fake siginfo + context struct
    data = struct.pack('<B', sig_num)
    # si_code, si_errno, si_pid
    data += struct.pack('<III', rand_int(rng, 32) & 0xFFFFFFFF, rand_int(rng, 32) & 0xFFFFFFFF, rand_int(rng, 32) & 0xFFFFFFFF)
    # Fake register values
    data += b''.join(struct.pack('<Q', rand_int(rng, 64) & 0xFFFFFFFFFFFFFFFF) for _ in range(16))
    return data


def gen_kernel_function_args(rng):
    """Generate arguments for internal kernel functions."""
    # Format: function selector (1B) + 4 args (8B each)
    func_id = rng.randint(0, 255)
    args = tuple((rand_int(rng, 64) & 0xFFFFFFFFFFFFFFFF) for _ in range(4))
    return struct.pack('<B', func_id) + struct.pack('<QQQQ', *args)


OPS = [
    (gen_syscall_simple, 3),
    (gen_syscall_with_ptr, 2),
    (gen_syscall_with_struct, 1),
    (gen_exception_vector, 1),
    (gen_signal_handler_input, 1),
    (gen_kernel_function_args, 2),
]


def generate_sequence(rng, n_ops=None):
    """Generate a sequence of kernel operations."""
    n_ops = n_ops if n_ops is not None else rng.randint(1, 5)
    ops = []
    for _ in range(n_ops):
        op, weight = rng.choices(OPS, weights=[w for _, w in OPS], k=1)[0]
        ops.append(op(rng))
    return b''.join(ops)


def generate_seed(rng):
    """Generate a single fuzz seed."""
    seq = generate_sequence(rng)
    if rng.random() < 0.1:
        seq = seq[:rng.randint(0, len(seq))]  # sometimes truncate
    return seq


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("out_dir")
    ap.add_argument("--count", type=int, default=20)
    ap.add_argument("--seed", type=int, default=None)
    args = ap.parse_args()

    rng = random.Random(args.seed)
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for i in range(args.count):
        data = generate_seed(rng)
        (out / f"gen_{i:04d}.bin").write_bytes(data)
    print(f"wrote {args.count} kernel seed(s) to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
