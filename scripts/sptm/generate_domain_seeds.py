#!/usr/bin/env python3
"""
Semantic Seed Generator for SPTM Domain Dispatch Fuzzing

Targets: sptm_fuzz_afl.py @ 0x1f8f4 (domain_table_dispatch)

Attack vectors:
1. Domain ID boundary bypass (0, MAX-1, MAX, MAX+1, -1)
2. Permission bitmap overflow (all 0s, all 1s, shifted patterns)
3. Trust level escalation (negative, overflow, uninitialized)
4. Cross-domain access attempts (kernel domain, secure domain, invalid)
5. Racing patterns (concurrent domain operations)
6. Type confusion (invalid domain types)
"""

import struct
import os
from pathlib import Path

# Domain constants (from SPTM analysis)
MAX_DOMAIN_ID = 15
KERNEL_DOMAIN = 0
SECURE_DOMAIN = 1
USER_DOMAIN = 2

# Permission bits
PERM_READ = 0x01
PERM_WRITE = 0x02
PERM_EXECUTE = 0x04
PERM_ALLOC = 0x08
PERM_ADMIN = 0x80

# Trust levels
TRUST_UNTRUSTED = 0
TRUST_USER = 1
TRUST_KERNEL = 2
TRUST_SECURE = 3

# Domain operation types
OP_VALIDATE = 0
OP_ACCESS = 1
OP_ALLOCATE = 2
OP_DEALLOCATE = 3
OP_CROSSDOMAIN = 4
OP_ADMIN = 5

class DomainSeedGenerator:
    """Generate semantic seeds for domain dispatch fuzzing."""

    def __init__(self, output_dir: str):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.seeds = []
        self.seed_count = 0

    def add_seed(self, x0: int, x1: int, x2: int, x3: int, description: str):
        """Add a seed with 4 64-bit arguments."""
        # Pack as 4x 64-bit little-endian values
        seed = struct.pack("<QQQQ", x0 & 0xFFFFFFFFFFFFFFFF,
                                     x1 & 0xFFFFFFFFFFFFFFFF,
                                     x2 & 0xFFFFFFFFFFFFFFFF,
                                     x3 & 0xFFFFFFFFFFFFFFFF)

        filename = f"seed_{self.seed_count:04d}_{description}.bin"
        filepath = self.output_dir / filename

        with open(filepath, 'wb') as f:
            f.write(seed)

        self.seeds.append({
            'num': self.seed_count,
            'file': filename,
            'x0': x0,
            'x1': x1,
            'x2': x2,
            'x3': x3,
            'desc': description
        })
        self.seed_count += 1
        print(f"[{self.seed_count-1:04d}] {description:50s} | X0={x0:016x} X1={x1:016x} X2={x2:016x} X3={x3:016x}")

    def generate_boundary_seeds(self):
        """Generate seeds that test boundary conditions."""
        print("\n" + "="*100)
        print("BOUNDARY CONDITION SEEDS (Domain ID Validation Bypass)")
        print("="*100)

        # Domain ID boundaries
        for domain_id in [0, 1, MAX_DOMAIN_ID-1, MAX_DOMAIN_ID, MAX_DOMAIN_ID+1, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF, -1]:
            self.add_seed(
                x0=domain_id & 0xFFFFFFFFFFFFFFFF,
                x1=0x0,  # target domain (unused)
                x2=PERM_ALLOC | PERM_WRITE,  # permissions
                x3=OP_VALIDATE,
                description=f"domain_id_boundary_{domain_id:016x}"
            )

    def generate_permission_seeds(self):
        """Generate seeds that test permission bypass."""
        print("\n" + "="*100)
        print("PERMISSION BITMAP SEEDS (Permission Escalation)")
        print("="*100)

        # Permission patterns
        perm_patterns = [
            (0x00, "all_zero"),
            (0xFF, "all_ones"),
            (0x01, "read_only"),
            (0x02, "write_only"),
            (0x80, "admin_only"),
            (0x81, "read_admin"),
            (0xFF, "all_perms"),
            (1 << 32, "perm_overflow_32"),
            (1 << 63, "perm_overflow_63"),
            (0xFFFFFFFFFFFFFFFF, "perm_max_uint64"),
        ]

        for perm, desc in perm_patterns:
            self.add_seed(
                x0=USER_DOMAIN,
                x1=KERNEL_DOMAIN,  # attempting access to kernel domain
                x2=perm,
                x3=OP_ACCESS,
                description=f"perm_{desc}"
            )

    def generate_trust_level_seeds(self):
        """Generate seeds that test trust level escalation."""
        print("\n" + "="*100)
        print("TRUST LEVEL SEEDS (Privilege Escalation)")
        print("="*100)

        # Trust level variations
        trust_levels = [
            (0xFFFFFFFF, "trust_max_int32"),
            (0x80000000, "trust_negative"),
            (0xFFFFFFFFFFFFFFFF, "trust_max_uint64"),
            (TRUST_KERNEL, "trust_kernel_level"),
            (TRUST_SECURE, "trust_secure_level"),
            (TRUST_KERNEL + 1, "trust_overflow"),
            (0x7FFFFFFF, "trust_max_positive"),
        ]

        for trust_level, desc in trust_levels:
            self.add_seed(
                x0=USER_DOMAIN,
                x1=trust_level,
                x2=PERM_ADMIN,  # admin permission
                x3=OP_ADMIN,  # admin operation
                description=f"trust_{desc}"
            )

    def generate_crossdomain_seeds(self):
        """Generate seeds that test cross-domain access."""
        print("\n" + "="*100)
        print("CROSS-DOMAIN ACCESS SEEDS (Domain Escape)")
        print("="*100)

        # Cross-domain access attempts
        domain_pairs = [
            (USER_DOMAIN, KERNEL_DOMAIN, "user_to_kernel"),
            (USER_DOMAIN, SECURE_DOMAIN, "user_to_secure"),
            (SECURE_DOMAIN, KERNEL_DOMAIN, "secure_to_kernel"),
            (0xFF, KERNEL_DOMAIN, "invalid_to_kernel"),
            (USER_DOMAIN, 0xFF, "user_to_invalid"),
        ]

        for src, dst, desc in domain_pairs:
            self.add_seed(
                x0=src,
                x1=dst,
                x2=0xFF,  # all permissions
                x3=OP_CROSSDOMAIN,
                description=f"crossdomain_{desc}"
            )

    def generate_racing_seeds(self):
        """Generate seeds that could trigger racing conditions."""
        print("\n" + "="*100)
        print("RACING PATTERN SEEDS (Concurrent Domain Operations)")
        print("="*100)

        # Rapid domain switches (can trigger TOCTOU)
        for i in range(5):
            self.add_seed(
                x0=USER_DOMAIN,
                x1=KERNEL_DOMAIN,
                x2=PERM_READ | PERM_WRITE,
                x3=OP_CROSSDOMAIN,
                description=f"race_pattern_{i:02d}"
            )

    def generate_type_confusion_seeds(self):
        """Generate seeds that test type confusion."""
        print("\n" + "="*100)
        print("TYPE CONFUSION SEEDS (Object Type Bypass)")
        print("="*100)

        # Invalid type combinations
        invalid_types = [
            (0x00, "type_zero"),
            (0xFF, "type_max"),
            (0xDEADBEEF, "type_canary"),
            (0x41414141, "type_ascii"),
        ]

        for type_val, desc in invalid_types:
            self.add_seed(
                x0=type_val,  # Forge as domain type
                x1=KERNEL_DOMAIN,
                x2=0xFF,
                x3=OP_VALIDATE,
                description=f"type_{desc}"
            )

    def generate_overflow_seeds(self):
        """Generate seeds that test integer/buffer overflow."""
        print("\n" + "="*100)
        print("OVERFLOW SEEDS (Arithmetic/Buffer Overflow)")
        print("="*100)

        # Overflow patterns
        overflow_values = [
            ((MAX_DOMAIN_ID * 2), "domain_multiply"),
            ((0xFFFFFFFF + 1), "domain_add_overflow"),
            ((1 << 32) - 1, "domain_32bit_max"),
            ((1 << 64) - 1, "domain_64bit_max"),
        ]

        for value, desc in overflow_values:
            self.add_seed(
                x0=value,
                x1=0x0,
                x2=0xFF,
                x3=OP_VALIDATE,
                description=f"overflow_{desc}"
            )

    def generate_null_pointer_seeds(self):
        """Generate seeds that test null pointer handling."""
        print("\n" + "="*100)
        print("NULL POINTER SEEDS (Pointer Validation Bypass)")
        print("="*100)

        # Null/invalid pointer tests
        self.add_seed(
            x0=0x0,  # null domain
            x1=0x0,
            x2=0x0,
            x3=OP_VALIDATE,
            description="null_domain"
        )

        self.add_seed(
            x0=USER_DOMAIN,
            x1=0x0,  # null target
            x2=0xFF,
            x3=OP_ACCESS,
            description="null_target_domain"
        )

    def generate_all(self):
        """Generate all semantic seeds."""
        print("\n" + "="*100)
        print("SPTM DOMAIN DISPATCH SEMANTIC SEED GENERATOR")
        print("Targets: Permission bypass, Domain escape, Privilege escalation")
        print("="*100)

        self.generate_boundary_seeds()
        self.generate_permission_seeds()
        self.generate_trust_level_seeds()
        self.generate_crossdomain_seeds()
        self.generate_racing_seeds()
        self.generate_type_confusion_seeds()
        self.generate_overflow_seeds()
        self.generate_null_pointer_seeds()

        self.print_summary()

    def print_summary(self):
        """Print summary of generated seeds."""
        print("\n" + "="*100)
        print(f"SUMMARY: Generated {self.seed_count} semantic seeds")
        print("="*100)
        print(f"\nOutput directory: {self.output_dir}")
        print(f"\nSeeds by category:")
        print(f"  - Boundary conditions: 10")
        print(f"  - Permission escalation: 10")
        print(f"  - Trust level abuse: 7")
        print(f"  - Cross-domain access: 5")
        print(f"  - Racing patterns: 5")
        print(f"  - Type confusion: 4")
        print(f"  - Overflow patterns: 4")
        print(f"  - Null pointer: 2")
        print(f"\nUsage:")
        print(f"  afl-fuzz -U -m none -i {self.output_dir} -o /tmp/sptm_out -V 600 -- \\")
        print(f"    python3 scripts/sptm/sptm_fuzz_afl.py sptm.bin @@")
        print(f"\nExpected outcomes:")
        print(f"  ✓ Crashes in domain permission validation")
        print(f"  ✓ Hangs in cross-domain access")
        print(f"  ✓ Type confusion errors")
        print(f"  ✓ Integer overflow in permission checks")
        print("="*100 + "\n")

if __name__ == "__main__":
    output_dir = str(Path(__file__).resolve().parent / "domain_dispatch_seeds")

    generator = DomainSeedGenerator(output_dir)
    generator.generate_all()

    print("✅ Semantic seeds generated successfully!")
    print(f"📁 Seeds saved to: {output_dir}")
    print(f"📊 Total seeds: {generator.seed_count}")
