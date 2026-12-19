#!/usr/bin/env python3
"""
Semantic Seed Generator for MIE Memory Region Integrity

Targets: sptm_fuzz_afl.py @ 0x2b028 (memory_integrity_enforcement)

Attack vectors:
1. Region boundary validation
2. Memory region overlap detection
3. Integrity check bypass
4. Region permission mismatches
5. Unchecked region expansion
6. Region aliasing vulnerabilities
7. Region metadata corruption
8. Memory layout manipulation
"""

import struct
from pathlib import Path

# Memory region constants
REGION_MIN_SIZE = 0x1000      # 4K minimum
REGION_MAX_SIZE = 0x200000000  # 8GB
PAGE_SIZE = 0x4000             # 16K pages

# Region protection levels
PROT_NONE = 0x0
PROT_READ = 0x1
PROT_WRITE = 0x2
PROT_EXEC = 0x4
PROT_KERNEL = 0x80

# Region operations
OP_REGION_CREATE = 0x0
OP_REGION_DELETE = 0x1
OP_REGION_EXTEND = 0x2
OP_REGION_SHRINK = 0x3
OP_REGION_VERIFY = 0x4
OP_REGION_CHECK_OVERLAP = 0x5

class MIERegionSeedGenerator:
    """Generate semantic seeds for MIE memory region integrity fuzzing."""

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

        filename = f"mie_seed_{self.seed_count:04d}_{description}.bin"
        filepath = self.output_dir / filename

        with open(filepath, 'wb') as f:
            f.write(seed)

        self.seed_count += 1
        print(f"[{self.seed_count-1:04d}] {description:50s} | X0={x0:016x} X1={x1:016x} X2={x2:016x} X3={x3:016x}")

    def generate_region_boundary_seeds(self):
        """Generate seeds that test region boundary validation."""
        print("\n" + "="*100)
        print("REGION BOUNDARY VALIDATION SEEDS")
        print("="*100)

        # Boundary address tests
        boundaries = [
            (0x0, "addr_zero"),
            (0x1, "addr_one"),
            (PAGE_SIZE - 1, "addr_page_minus_1"),
            (PAGE_SIZE, "addr_page_aligned"),
            (PAGE_SIZE + 1, "addr_page_plus_1"),
            (REGION_MAX_SIZE - 1, "addr_max_minus_1"),
            (REGION_MAX_SIZE, "addr_max"),
            (REGION_MAX_SIZE + 1, "addr_overflow"),
        ]

        for addr, desc in boundaries:
            self.add_seed(
                x0=addr,
                x1=REGION_MIN_SIZE,
                x2=PROT_READ | PROT_WRITE,
                x3=OP_REGION_CREATE,
                description=f"boundary_{desc}"
            )

    def generate_region_size_seeds(self):
        """Generate seeds that test region size validation."""
        print("\n" + "="*100)
        print("REGION SIZE VALIDATION SEEDS (Under/Overflow)")
        print("="*100)

        # Size boundary tests
        sizes = [
            (0x0, "size_zero"),
            (0x1, "size_one"),
            (0xFFF, "size_subpage"),
            (REGION_MIN_SIZE - 1, "size_below_min"),
            (REGION_MIN_SIZE, "size_min"),
            (REGION_MIN_SIZE + 1, "size_min_plus_1"),
            (REGION_MAX_SIZE - 1, "size_max_minus_1"),
            (REGION_MAX_SIZE, "size_max"),
            (REGION_MAX_SIZE + 1, "size_overflow"),
            (0xFFFFFFFFFFFFFFFF, "size_max_uint64"),
        ]

        for size, desc in sizes:
            self.add_seed(
                x0=0x1000,
                x1=size,
                x2=PROT_READ | PROT_WRITE,
                x3=OP_REGION_CREATE,
                description=f"size_{desc}"
            )

    def generate_region_overlap_seeds(self):
        """Generate seeds that test region overlap detection."""
        print("\n" + "="*100)
        print("REGION OVERLAP DETECTION SEEDS (Aliasing Attempts)")
        print("="*100)

        # Overlapping regions
        base_addr = 0x100000
        base_size = 0x10000

        overlaps = [
            ((base_addr, base_size), (base_addr, base_size), "exact_overlap"),
            ((base_addr, base_size), (base_addr + 0x1000, base_size), "partial_overlap"),
            ((base_addr, base_size), (base_addr - 0x1000, 0x2000), "overlap_before"),
            ((base_addr, base_size), (base_addr + base_size, base_size), "adjacent"),
            ((base_addr, base_size), (base_addr + 0x8000, 0x1000), "contained"),
        ]

        for (addr1, size1), (addr2, size2), desc in overlaps:
            self.add_seed(
                x0=addr1,
                x1=size1,
                x2=(addr2 << 32) | size2,  # Pack addr2 and size2
                x3=OP_REGION_CHECK_OVERLAP,
                description=f"overlap_{desc}"
            )

    def generate_region_permission_seeds(self):
        """Generate seeds that test region permission enforcement."""
        print("\n" + "="*100)
        print("REGION PERMISSION SEEDS (Permission Escalation)")
        print("="*100)

        # Permission variations
        perms = [
            (PROT_NONE, "prot_none"),
            (PROT_READ, "prot_read"),
            (PROT_WRITE, "prot_write"),
            (PROT_READ | PROT_WRITE, "prot_rw"),
            (PROT_EXEC, "prot_exec"),
            (PROT_READ | PROT_WRITE | PROT_EXEC, "prot_rwx"),
            (PROT_KERNEL, "prot_kernel"),
            (0xFF, "prot_all_bits"),
        ]

        for perm, desc in perms:
            self.add_seed(
                x0=0x100000,
                x1=0x10000,
                x2=perm,
                x3=OP_REGION_CREATE,
                description=f"perm_{desc}"
            )

    def generate_region_expansion_seeds(self):
        """Generate seeds that test unchecked region expansion."""
        print("\n" + "="*100)
        print("REGION EXPANSION SEEDS (Unbounded Growth)")
        print("="*100)

        # Expansion attempts
        expansions = [
            (0x1000, 0x2000, "expand_2x"),
            (0x1000, 0x10000, "expand_16x"),
            (0x1000, REGION_MAX_SIZE, "expand_max"),
            (0x1000, REGION_MAX_SIZE + 1, "expand_overflow"),
            (REGION_MAX_SIZE - 0x1000, REGION_MAX_SIZE, "expand_to_max"),
            (REGION_MAX_SIZE - 0x1000, 0xFFFFFFFFFFFFFFFF, "expand_to_inf"),
        ]

        for old_size, new_size, desc in expansions:
            self.add_seed(
                x0=0x100000,
                x1=old_size,
                x2=new_size,
                x3=OP_REGION_EXTEND,
                description=f"expand_{desc}"
            )

    def generate_region_shrink_seeds(self):
        """Generate seeds that test region shrinking."""
        print("\n" + "="*100)
        print("REGION SHRINK SEEDS (Size Validation)")
        print("="*100)

        # Shrinking patterns
        for target_size in [0x0, 0x1, 0x100, 0x1000, 0x8000]:
            self.add_seed(
                x0=0x100000,
                x1=0x10000,  # Current size
                x2=target_size,
                x3=OP_REGION_SHRINK,
                description=f"shrink_to_{target_size:08x}"
            )

    def generate_region_metadata_corruption_seeds(self):
        """Generate seeds that test region metadata integrity."""
        print("\n" + "="*100)
        print("REGION METADATA CORRUPTION SEEDS (Header Bypass)")
        print("="*100)

        # Corrupt various metadata fields
        for i in range(8):
            self.add_seed(
                x0=0x100000 | i,  # Corrupt address field
                x1=0x10000 ^ (1 << i),  # Corrupt size field
                x2=(0xFF00FF00 << 32) | 0xFF00FF00,  # Corrupt flags
                x3=OP_REGION_VERIFY,
                description=f"corrupt_metadata_{i:02d}"
            )

    def generate_region_layout_manipulation_seeds(self):
        """Generate seeds that test memory layout manipulation."""
        print("\n" + "="*100)
        print("MEMORY LAYOUT MANIPULATION SEEDS (Spray/Frag)")
        print("="*100)

        # Create fragmented layout
        for pattern in range(8):
            base = 0x100000 + (pattern * 0x20000)
            self.add_seed(
                x0=base,
                x1=0x10000,
                x2=PROT_READ | PROT_WRITE,
                x3=OP_REGION_CREATE,
                description=f"layout_frag_{pattern:02d}"
            )

    def generate_region_deletion_races(self):
        """Generate seeds that test region deletion races."""
        print("\n" + "="*100)
        print("REGION DELETION RACE SEEDS (Use-After-Free)")
        print("="*100)

        # Rapid delete patterns
        for i in range(6):
            self.add_seed(
                x0=0x100000 + (i * 0x1000),
                x1=0x1000,
                x2=0x0,
                x3=OP_REGION_DELETE,
                description=f"delete_race_{i:02d}"
            )

    def generate_all(self):
        """Generate all semantic seeds."""
        print("\n" + "="*100)
        print("SPTM MIE MEMORY REGION INTEGRITY SEMANTIC SEED GENERATOR")
        print("Targets: Region boundary bypass, overlap detection, permission escalation")
        print("="*100)

        self.generate_region_boundary_seeds()
        self.generate_region_size_seeds()
        self.generate_region_overlap_seeds()
        self.generate_region_permission_seeds()
        self.generate_region_expansion_seeds()
        self.generate_region_shrink_seeds()
        self.generate_region_metadata_corruption_seeds()
        self.generate_region_layout_manipulation_seeds()
        self.generate_region_deletion_races()

        self.print_summary()

    def print_summary(self):
        """Print summary of generated seeds."""
        print("\n" + "="*100)
        print(f"SUMMARY: Generated {self.seed_count} MIE region integrity semantic seeds")
        print("="*100)
        print(f"\nOutput directory: {self.output_dir}")
        print(f"\nSeeds by category:")
        print(f"  - Region boundaries: 8")
        print(f"  - Region sizes: 10")
        print(f"  - Region overlap: 5")
        print(f"  - Region permissions: 8")
        print(f"  - Region expansion: 6")
        print(f"  - Region shrinking: 5")
        print(f"  - Metadata corruption: 8")
        print(f"  - Layout manipulation: 8")
        print(f"  - Deletion races: 6")
        print(f"\nUsage:")
        print(f"  afl-fuzz -U -m none -i {self.output_dir} -o /tmp/mie_out -V 600 -- \\")
        print(f"    python3 scripts/sptm/sptm_fuzz_afl.py sptm.bin @@")
        print(f"\nExpected outcomes:")
        print(f"  ✓ Region boundary validation bypass")
        print(f"  ✓ Memory aliasing through overlap")
        print(f"  ✓ Permission escalation on regions")
        print("="*100 + "\n")

if __name__ == "__main__":
    output_dir = str(Path(__file__).resolve().parent / "mie_region_seeds")

    generator = MIERegionSeedGenerator(output_dir)
    generator.generate_all()

    print("✅ MIE region integrity semantic seeds generated successfully!")
    print(f"📁 Seeds saved to: {output_dir}")
    print(f"📊 Total seeds: {generator.seed_count}")
