#!/usr/bin/env python3
"""
Semantic Seed Generator for Kernel IPC/Mach Registry Fuzzing

Targets: kernel_fuzz_afl.py @ 0x4131594 (ptrace -> IPC port registry)

Attack vectors:
1. Port lifecycle racing (create/destroy/create -> UAF)
2. Message type confusion (invalid port right types)
3. Right amplification (forge send/receive rights)
4. Port name injection (special values, kernel ports)
5. Reply port cycles (circular dependencies)
6. Capability leaks (port address disclosure)
7. Registry corruption (concurrent modifications)
8. Memory allocator abuse (predictable zone allocation)
"""

import struct
from pathlib import Path

# Mach port constants
MACH_PORT_NULL = 0x0
MACH_PORT_DEAD = 0xFFFFFFFF
MACH_PORT_KERNEL = 0x1  # Kernel reserved
MACH_PORT_SPECIAL = 0x2

# Port right types
RIGHT_SEND = 0x1
RIGHT_RECEIVE = 0x2
RIGHT_SEND_ONCE = 0x4
RIGHT_NOTIFY = 0x8
RIGHT_DEAD_NAME = 0x10

# IPC operations
OP_PORT_INSERT = 0x0
OP_PORT_REMOVE = 0x1
OP_MSG_SEND = 0x2
OP_MSG_RECV = 0x3
OP_PORT_ALLOCATE = 0x4
OP_PORT_DESTROY = 0x5
OP_RIGHT_OBTAIN = 0x6

class IPCSeedGenerator:
    """Generate semantic seeds for IPC/Mach registry fuzzing."""

    def __init__(self, output_dir: str):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.seed_count = 0

    def add_seed(self, x0: int, x1: int, x2: int, x3: int, description: str):
        """Add a seed with 4 64-bit arguments."""
        seed = struct.pack("<QQQQ", x0 & 0xFFFFFFFFFFFFFFFF,
                                     x1 & 0xFFFFFFFFFFFFFFFF,
                                     x2 & 0xFFFFFFFFFFFFFFFF,
                                     x3 & 0xFFFFFFFFFFFFFFFF)

        filename = f"ipc_seed_{self.seed_count:04d}_{description}.bin"
        filepath = self.output_dir / filename

        with open(filepath, 'wb') as f:
            f.write(seed)

        self.seed_count += 1
        print(f"[{self.seed_count-1:04d}] {description:50s} | X0={x0:016x} X1={x1:016x} X2={x2:016x} X3={x3:016x}")

    def generate_port_lifecycle_seeds(self):
        """Generate seeds for port lifecycle racing (UAF vector)."""
        print("\n" + "="*100)
        print("PORT LIFECYCLE RACING SEEDS (UAF Trigger)")
        print("="*100)

        # Create/destroy/create patterns - classic UAF
        for i in range(5):
            self.add_seed(
                x0=MACH_PORT_NULL,     # Allocate new port
                x1=0x1000,             # Size (zone allocation hint)
                x2=RIGHT_SEND | RIGHT_RECEIVE,
                x3=OP_PORT_ALLOCATE,
                description=f"lifecycle_alloc_{i:02d}"
            )

        # Rapid destroy cycles
        for port_name in [0x1, 0x2, 0x100, 0x1000, 0x10000]:
            self.add_seed(
                x0=port_name,
                x1=0x0,
                x2=0x0,
                x3=OP_PORT_DESTROY,
                description=f"lifecycle_destroy_{port_name:08x}"
            )

    def generate_message_type_confusion_seeds(self):
        """Generate seeds for message type confusion."""
        print("\n" + "="*100)
        print("MESSAGE TYPE CONFUSION SEEDS (Type Dispatch Bypass)")
        print("="*100)

        # Invalid message types
        invalid_types = [
            (0x0, "msg_type_null"),
            (0xFF, "msg_type_max"),
            (0xDEADBEEF, "msg_type_canary"),
            (0x41414141, "msg_type_ascii"),
            (0x80000000, "msg_type_negative"),
        ]

        for msg_type, desc in invalid_types:
            self.add_seed(
                x0=msg_type,
                x1=0x1,                # Port count
                x2=RIGHT_SEND,         # Right type
                x3=OP_MSG_SEND,
                description=f"msgtype_{desc}"
            )

    def generate_right_amplification_seeds(self):
        """Generate seeds for right amplification (privilege escalation)."""
        print("\n" + "="*100)
        print("RIGHT AMPLIFICATION SEEDS (Privilege Escalation)")
        print("="*100)

        # Forge all rights
        right_patterns = [
            (0x0, "right_none"),
            (RIGHT_SEND, "right_send"),
            (RIGHT_RECEIVE, "right_receive"),
            (RIGHT_SEND | RIGHT_RECEIVE, "right_send_receive"),
            (RIGHT_SEND | RIGHT_NOTIFY, "right_send_notify"),
            (0xFF, "right_all_bits"),
            (0xFFFFFFFF, "right_max_int32"),
        ]

        for right_bits, desc in right_patterns:
            self.add_seed(
                x0=0x1,                # Port to amplify
                x1=right_bits,         # Requested rights (try to escalate)
                x2=0x0,
                x3=OP_RIGHT_OBTAIN,
                description=f"rights_{desc}"
            )

    def generate_port_name_injection_seeds(self):
        """Generate seeds for port name injection (special values)."""
        print("\n" + "="*100)
        print("PORT NAME INJECTION SEEDS (Special Value Fuzzing)")
        print("="*100)

        # Special port names and kernel-space references
        special_names = [
            (MACH_PORT_NULL, "port_null"),
            (MACH_PORT_DEAD, "port_dead"),
            (MACH_PORT_KERNEL, "port_kernel"),
            (MACH_PORT_SPECIAL, "port_special"),
            (0x1, "port_1"),
            (0xFFFFFFFF, "port_max"),
            (0x80000000, "port_kernel_space"),
            (0xFFFF0000, "port_reserved_range"),
        ]

        for port_name, desc in special_names:
            self.add_seed(
                x0=port_name,
                x1=0x0,
                x2=RIGHT_SEND,
                x3=OP_PORT_INSERT,
                description=f"portname_{desc}"
            )

    def generate_reply_port_cycle_seeds(self):
        """Generate seeds for reply port cycles (circular dependencies)."""
        print("\n" + "="*100)
        print("REPLY PORT CYCLE SEEDS (Circular Dependencies)")
        print("="*100)

        # Create circular port dependencies
        for i in range(5):
            self.add_seed(
                x0=0x1 + i,            # Port A
                x1=0x1 + ((i + 1) % 5),  # Port B (creates cycle)
                x2=RIGHT_SEND,
                x3=OP_MSG_SEND,
                description=f"cycle_port_{i:02d}"
            )

    def generate_capability_leak_seeds(self):
        """Generate seeds for capability/address disclosure."""
        print("\n" + "="*100)
        print("CAPABILITY LEAK SEEDS (Information Disclosure)")
        print("="*100)

        # Try to leak kernel addresses through port operations
        for port_addr in [0x0, 0xFFFFFF8000000000, 0xFFFFFFFF80000000, 0xDEADBEEF00000000]:
            self.add_seed(
                x0=port_addr,  # Try to reference as port
                x1=0x1000,
                x2=RIGHT_RECEIVE,
                x3=OP_PORT_INSERT,
                description=f"leak_addr_{port_addr:016x}"
            )

    def generate_registry_corruption_seeds(self):
        """Generate seeds for concurrent registry modifications."""
        print("\n" + "="*100)
        print("REGISTRY CORRUPTION SEEDS (Concurrent Modification TOCTOU)")
        print("="*100)

        # Rapid concurrent operations (TOCTOU window)
        operations = [
            (OP_PORT_INSERT, "insert"),
            (OP_PORT_REMOVE, "remove"),
            (OP_PORT_ALLOCATE, "allocate"),
            (OP_PORT_DESTROY, "destroy"),
        ]

        for i in range(8):
            op, op_name = operations[i % len(operations)]
            self.add_seed(
                x0=0x1 + (i % 4),
                x1=0x0,
                x2=0x0,
                x3=op,
                description=f"toctou_{op_name}_{i:02d}"
            )

    def generate_allocator_abuse_seeds(self):
        """Generate seeds for memory allocator abuse (heap spray patterns)."""
        print("\n" + "="*100)
        print("ALLOCATOR ABUSE SEEDS (Zone Allocation Patterns)")
        print("="*100)

        # Specific size allocations to control zone fragmentation
        alloc_sizes = [
            (0x0, "alloc_zero"),
            (0x1, "alloc_one"),
            (0x10, "alloc_16"),
            (0x18, "alloc_24"),     # Common Mach port structure size
            (0x20, "alloc_32"),
            (0x40, "alloc_64"),
            (0x100, "alloc_256"),
            (0x1000, "alloc_4k"),
        ]

        for size, desc in alloc_sizes:
            self.add_seed(
                x0=MACH_PORT_NULL,
                x1=size,  # Allocation size
                x2=0x0,
                x3=OP_PORT_ALLOCATE,
                description=f"zonealloc_{desc}"
            )

    def generate_reference_counting_races(self):
        """Generate seeds for reference counting race conditions."""
        print("\n" + "="*100)
        print("REFERENCE COUNTING RACE SEEDS (Refcount Underflow)")
        print("="*100)

        # Rapid increment/decrement to trigger refcount bugs
        for i in range(6):
            self.add_seed(
                x0=0x1,              # Port with references
                x1=i,                # Reference delta (0-5)
                x2=RIGHT_SEND,
                x3=OP_RIGHT_OBTAIN,  # Obtain another reference
                description=f"refcount_obtain_{i:02d}"
            )

        # Rapid destroy to underflow
        for i in range(6):
            self.add_seed(
                x0=0x1,
                x1=0x0,
                x2=0x0,
                x3=OP_PORT_DESTROY,
                description=f"refcount_destroy_{i:02d}"
            )

    def generate_kernel_port_injection_seeds(self):
        """Generate seeds that try to inject into kernel port namespace."""
        print("\n" + "="*100)
        print("KERNEL PORT INJECTION SEEDS (Namespace Escape)")
        print("="*100)

        # Try to claim reserved kernel port slots
        for kernel_port in [0x1, 0x2, 0x3, 0xFFFFFFFF]:
            self.add_seed(
                x0=kernel_port,
                x1=0x1000,
                x2=RIGHT_SEND | RIGHT_RECEIVE,
                x3=OP_PORT_INSERT,
                description=f"kernel_inject_{kernel_port:08x}"
            )

    def generate_all(self):
        """Generate all semantic seeds."""
        print("\n" + "="*100)
        print("KERNEL IPC/MACH REGISTRY SEMANTIC SEED GENERATOR")
        print("Targets: Port UAF, Right amplification, Registry corruption")
        print("="*100)

        self.generate_port_lifecycle_seeds()
        self.generate_message_type_confusion_seeds()
        self.generate_right_amplification_seeds()
        self.generate_port_name_injection_seeds()
        self.generate_reply_port_cycle_seeds()
        self.generate_capability_leak_seeds()
        self.generate_registry_corruption_seeds()
        self.generate_allocator_abuse_seeds()
        self.generate_reference_counting_races()
        self.generate_kernel_port_injection_seeds()

        self.print_summary()

    def print_summary(self):
        """Print summary of generated seeds."""
        print("\n" + "="*100)
        print(f"SUMMARY: Generated {self.seed_count} IPC/Mach registry semantic seeds")
        print("="*100)
        print(f"\nOutput directory: {self.output_dir}")
        print(f"\nSeeds by category:")
        print(f"  - Port lifecycle racing: 10")
        print(f"  - Message type confusion: 5")
        print(f"  - Right amplification: 7")
        print(f"  - Port name injection: 8")
        print(f"  - Reply port cycles: 5")
        print(f"  - Capability leaks: 4")
        print(f"  - Registry corruption (TOCTOU): 8")
        print(f"  - Allocator abuse: 8")
        print(f"  - Reference counting races: 12")
        print(f"  - Kernel port injection: 4")
        print(f"\nUsage:")
        print(f"  afl-fuzz -U -m none -i {self.output_dir} -o /tmp/ipc_out -V 1200 -- \\")
        print(f"    python3 scripts/kernelcache/kernel_fuzz_afl.py kernelcache.bin @@")
        print(f"\nExpected outcomes:")
        print(f"  ✓ Crashes in port registry operations")
        print(f"  ✓ Use-after-free in port lifecycle")
        print(f"  ✓ Stale port references")
        print(f"  ✓ Arbitrary kernel memory access via type confusion")
        print("="*100 + "\n")

if __name__ == "__main__":
    output_dir = str(Path(__file__).resolve().parent / "ipc_registry_seeds")

    generator = IPCSeedGenerator(output_dir)
    generator.generate_all()

    print("✅ IPC/Mach registry semantic seeds generated successfully!")
    print(f"📁 Seeds saved to: {output_dir}")
    print(f"📊 Total seeds: {generator.seed_count}")
