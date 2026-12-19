#!/usr/bin/env python3
"""
Semantic Seed Generator for MTE Tag Validation Bypass

Targets: sptm_fuzz_afl.py @ 0x2b028 (mte_tag_validation)

Attack vectors:
1. Tag value bypass (all tag values, invalid tags)
2. Tag propagation during memory copy
3. Cross-domain tag conflicts
4. Tag scope violations
5. Tag permission escalation
6. Tag refresh/invalidation bypass
7. Untagged memory access
8. Tag exclusion bypass
"""

import struct
from pathlib import Path

# MTE constants
MTE_TAG_MASK = 0xF  # 4-bit tags (0-15)
MTE_VALID_TAGS = list(range(16))
MTE_TAG_NONE = 0x0
MTE_TAG_RESERVED = 0xF

# MTE operations
OP_TAG_CHECK = 0x0
OP_TAG_SET = 0x1
OP_TAG_COPY = 0x2
OP_TAG_CLEAR = 0x3
OP_TAG_VERIFY = 0x4
OP_TAG_REFRESH = 0x5

# MTE scope levels
SCOPE_USER = 0x0
SCOPE_KERNEL = 0x1
SCOPE_SECURE = 0x2
SCOPE_GPU = 0x3

class MTESeedGenerator:
    """Generate semantic seeds for MTE tag validation fuzzing."""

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

        filename = f"mte_seed_{self.seed_count:04d}_{description}.bin"
        filepath = self.output_dir / filename

        with open(filepath, 'wb') as f:
            f.write(seed)

        self.seed_count += 1
        print(f"[{self.seed_count-1:04d}] {description:50s} | X0={x0:016x} X1={x1:016x} X2={x2:016x} X3={x3:016x}")

    def generate_tag_value_seeds(self):
        """Generate seeds that test all possible tag values."""
        print("\n" + "="*100)
        print("MTE TAG VALUE SEEDS (All Tag Variants)")
        print("="*100)

        # Valid tags
        for tag in MTE_VALID_TAGS:
            self.add_seed(
                x0=tag,
                x1=0x1000,  # Memory address
                x2=0x1000,  # Size
                x3=OP_TAG_CHECK,
                description=f"tag_value_{tag:02x}"
            )

    def generate_tag_propagation_seeds(self):
        """Generate seeds for tag propagation during copy operations."""
        print("\n" + "="*100)
        print("TAG PROPAGATION SEEDS (Copy with Tag Mismatch)")
        print("="*100)

        # Copy between differently-tagged regions
        for src_tag in [0x0, 0x5, 0xA, 0xF]:
            for dst_tag in [0x0, 0x5, 0xA, 0xF]:
                if src_tag != dst_tag:
                    self.add_seed(
                        x0=src_tag,
                        x1=dst_tag,
                        x2=0x1000,  # Copy size
                        x3=OP_TAG_COPY,
                        description=f"copy_{src_tag:x}_to_{dst_tag:x}"
                    )

    def generate_cross_domain_tag_seeds(self):
        """Generate seeds for cross-domain tag conflicts."""
        print("\n" + "="*100)
        print("CROSS-DOMAIN TAG CONFLICT SEEDS")
        print("="*100)

        # Cross-domain tag access attempts
        domain_pairs = [
            (SCOPE_USER, SCOPE_KERNEL, "user_to_kernel"),
            (SCOPE_USER, SCOPE_SECURE, "user_to_secure"),
            (SCOPE_USER, SCOPE_GPU, "user_to_gpu"),
            (SCOPE_KERNEL, SCOPE_SECURE, "kernel_to_secure"),
            (SCOPE_GPU, SCOPE_KERNEL, "gpu_to_kernel"),
        ]

        for src_scope, dst_scope, desc in domain_pairs:
            self.add_seed(
                x0=(src_scope << 4) | 0x5,  # Source scope + tag
                x1=(dst_scope << 4) | 0xA,  # Destination scope + tag
                x2=0x1000,
                x3=OP_TAG_CHECK,
                description=f"domain_{desc}"
            )

    def generate_tag_scope_violation_seeds(self):
        """Generate seeds for tag scope violations."""
        print("\n" + "="*100)
        print("TAG SCOPE VIOLATION SEEDS (Boundary Crossing)")
        print("="*100)

        # Try to access tags outside allowed scope
        scope_violations = [
            (SCOPE_USER, 0x0, "user_scope_zero"),
            (SCOPE_USER, SCOPE_KERNEL, "user_access_kernel_scope"),
            (SCOPE_USER, 0xFF, "user_scope_invalid"),
            (SCOPE_GPU, SCOPE_SECURE, "gpu_access_secure"),
        ]

        for scope, access_scope, desc in scope_violations:
            self.add_seed(
                x0=scope,
                x1=access_scope,
                x2=0x1000,
                x3=OP_TAG_VERIFY,
                description=f"scope_{desc}"
            )

    def generate_tag_permission_escalation_seeds(self):
        """Generate seeds for tag permission escalation."""
        print("\n" + "="*100)
        print("TAG PERMISSION ESCALATION SEEDS (Privilege Bypass)")
        print("="*100)

        # Try to escalate tag permissions
        escalation_attempts = [
            (0x0, 0xFF, "perms_all_bits"),
            (0x1, 0x80000000, "perms_bit_31"),
            (0x0, 0xFFFFFFFF, "perms_max_int32"),
            (0x5, 0xFFFFFFFFFFFFFFFF, "perms_max_int64"),
        ]

        for tag, perms, desc in escalation_attempts:
            self.add_seed(
                x0=tag,
                x1=perms,
                x2=0x1000,
                x3=OP_TAG_SET,
                description=f"escalate_{desc}"
            )

    def generate_tag_refresh_bypass_seeds(self):
        """Generate seeds for tag refresh/invalidation bypass."""
        print("\n" + "="*100)
        print("TAG REFRESH BYPASS SEEDS (Stale Tag Usage)")
        print("="*100)

        # Try to use stale tags without refresh
        for i in range(8):
            self.add_seed(
                x0=i,  # Old tag value
                x1=0x0,  # No refresh
                x2=0x1000,
                x3=OP_TAG_CHECK,
                description=f"stale_tag_{i:02d}"
            )

    def generate_untagged_access_seeds(self):
        """Generate seeds for untagged memory access."""
        print("\n" + "="*100)
        print("UNTAGGED MEMORY ACCESS SEEDS (Tag Requirement Bypass)")
        print("="*100)

        # Try to access memory without tags
        for size in [0x0, 0x1, 0x10, 0x1000, 0x10000]:
            self.add_seed(
                x0=MTE_TAG_NONE,  # No tag
                x1=0x1000,        # Address
                x2=size,
                x3=OP_TAG_CHECK,
                description=f"untagged_size_{size:08x}"
            )

    def generate_tag_exclusion_bypass_seeds(self):
        """Generate seeds for tag exclusion bypass."""
        print("\n" + "="*100)
        print("TAG EXCLUSION BYPASS SEEDS (Forbidden Tag Access)")
        print("="*100)

        # Try to use excluded/forbidden tags
        forbidden_tags = [0xE, 0xF, 0xDEAD, 0xFFFF]

        for tag in forbidden_tags:
            self.add_seed(
                x0=tag,
                x1=0x1000,
                x2=0x1000,
                x3=OP_TAG_SET,
                description=f"forbidden_tag_{tag:04x}"
            )

    def generate_tag_boundary_seeds(self):
        """Generate seeds for tag boundary violations."""
        print("\n" + "="*100)
        print("TAG BOUNDARY SEEDS (Edge Cases)")
        print("="*100)

        # Boundary test values
        boundaries = [
            (0x0, "boundary_zero"),
            (0x1, "boundary_one"),
            (0x7, "boundary_max_valid"),
            (0x8, "boundary_overflow"),
            (0xF, "boundary_max_tag"),
            (0x10, "boundary_beyond_max"),
            (0xFFFFFFFF, "boundary_max_int32"),
        ]

        for tag, desc in boundaries:
            self.add_seed(
                x0=tag,
                x1=0x1000,
                x2=0x1000,
                x3=OP_TAG_CHECK,
                description=f"tag_{desc}"
            )

    def generate_all(self):
        """Generate all semantic seeds."""
        print("\n" + "="*100)
        print("SPTM MTE TAG VALIDATION SEMANTIC SEED GENERATOR")
        print("Targets: MTE tag bypass, tag propagation, cross-domain tag conflicts")
        print("="*100)

        self.generate_tag_value_seeds()
        self.generate_tag_propagation_seeds()
        self.generate_cross_domain_tag_seeds()
        self.generate_tag_scope_violation_seeds()
        self.generate_tag_permission_escalation_seeds()
        self.generate_tag_refresh_bypass_seeds()
        self.generate_untagged_access_seeds()
        self.generate_tag_exclusion_bypass_seeds()
        self.generate_tag_boundary_seeds()

        self.print_summary()

    def print_summary(self):
        """Print summary of generated seeds."""
        print("\n" + "="*100)
        print(f"SUMMARY: Generated {self.seed_count} MTE tag validation semantic seeds")
        print("="*100)
        print(f"\nOutput directory: {self.output_dir}")
        print(f"\nSeeds by category:")
        print(f"  - Tag values: 16")
        print(f"  - Tag propagation: 9")
        print(f"  - Cross-domain conflicts: 5")
        print(f"  - Scope violations: 4")
        print(f"  - Permission escalation: 4")
        print(f"  - Refresh bypass: 8")
        print(f"  - Untagged access: 5")
        print(f"  - Exclusion bypass: 4")
        print(f"  - Boundary cases: 7")
        print(f"\nUsage:")
        print(f"  afl-fuzz -U -m none -i {self.output_dir} -o /tmp/mte_out -V 600 -- \\")
        print(f"    python3 scripts/sptm/sptm_fuzz_afl.py sptm.bin @@ 0x2b028")
        print(f"\nExpected outcomes:")
        print(f"  ✓ MTE tag validation bypass")
        print(f"  ✓ Tag propagation errors")
        print(f"  ✓ Cross-domain tag access")
        print("="*100 + "\n")

if __name__ == "__main__":
    output_dir = str(Path(__file__).resolve().parent / "mte_tag_seeds")

    generator = MTESeedGenerator(output_dir)
    generator.generate_all()

    print("✅ MTE tag validation semantic seeds generated successfully!")
    print(f"📁 Seeds saved to: {output_dir}")
    print(f"📊 Total seeds: {generator.seed_count}")
