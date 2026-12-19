#!/usr/bin/env python3
"""
Semantic Seed Generator for SPTM Hibernation Memory Mapping Fuzzing

Targets: sptm_fuzz_afl.py @ 0x1b7ac (hibernation_memory_mapping)

Attack vectors:
1. HIB image header validation bypass
2. Physical memory range check bypass
3. Memory protection level escalation
4. Page table entry forgery
5. IOMMU descriptor manipulation
6. Compression/decompression overflow
7. Handoff page management exploit
8. Memory region aliasing
"""

import struct
import os
from pathlib import Path

# HIB (Hibernation) constants
HIB_MAGIC = 0x48494200  # "HIB\0"
HIB_MAX_PAGES = 0x100000  # 1M pages
HIB_MAX_HANDOFF = 0x1000  # 4K handoff pages

# Physical memory boundaries
PHYS_BASE = 0x0
PHYS_END = 0x200000000  # 8GB (typical limit)
PHYS_KERNEL_START = 0x800000  # Kernel starts here

# Memory protection levels
PROT_NONE = 0x0
PROT_READ = 0x1
PROT_WRITE = 0x2
PROT_EXEC = 0x4
PROT_KERNEL = 0x80

# Page table entry components
PTE_VALID = 0x1
PTE_WRITABLE = 0x2
PTE_USER = 0x4
PTE_WRITETHROUGH = 0x8
PTE_NOCACHE = 0x10
PTE_EXEC = 0x20

class HibernationSeedGenerator:
    """Generate semantic seeds for hibernation mapping fuzzing."""

    def __init__(self, output_dir: str):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.seeds = []
        self.seed_count = 0

    def add_seed(self, x0: int, x1: int, x2: int, x3: int, description: str):
        """Add a seed with 4 64-bit arguments."""
        seed = struct.pack("<QQQQ", x0 & 0xFFFFFFFFFFFFFFFF,
                                     x1 & 0xFFFFFFFFFFFFFFFF,
                                     x2 & 0xFFFFFFFFFFFFFFFF,
                                     x3 & 0xFFFFFFFFFFFFFFFF)

        filename = f"hib_seed_{self.seed_count:04d}_{description}.bin"
        filepath = self.output_dir / filename

        with open(filepath, 'wb') as f:
            f.write(seed)

        self.seed_count += 1
        print(f"[{self.seed_count-1:04d}] {description:50s} | X0={x0:016x} X1={x1:016x} X2={x2:016x} X3={x3:016x}")

    def generate_header_seeds(self):
        """Generate seeds that test HIB header validation."""
        print("\n" + "="*100)
        print("HIB IMAGE HEADER VALIDATION SEEDS")
        print("="*100)

        # Valid header
        self.add_seed(
            x0=HIB_MAGIC,  # Correct magic
            x1=0x1000,     # Header size
            x2=0x0,        # Flags
            x3=0x0,        # Reserved
            description="header_valid_magic"
        )

        # Invalid magic variants
        for magic in [0x0, 0xFFFFFFFF, 0x48494201, 0x4849420A, 0xDEADBEEF]:
            self.add_seed(
                x0=magic,
                x1=0x1000,
                x2=0x0,
                x3=0x0,
                description=f"header_invalid_magic_{magic:08x}"
            )

        # Header size boundary tests
        for size in [0x0, 0x1, 0xFFF, 0x1000, 0x1001, 0xFFFFFFFF]:
            self.add_seed(
                x0=HIB_MAGIC,
                x1=size,
                x2=0x0,
                x3=0x0,
                description=f"header_size_{size:08x}"
            )

    def generate_physmem_seeds(self):
        """Generate seeds that test physical memory range validation."""
        print("\n" + "="*100)
        print("PHYSICAL MEMORY RANGE VALIDATION SEEDS")
        print("="*100)

        # Physical address boundaries
        phys_addresses = [
            (PHYS_BASE, "phys_base"),
            (PHYS_BASE + 1, "phys_base_plus_1"),
            (PHYS_END - 1, "phys_end_minus_1"),
            (PHYS_END, "phys_end_boundary"),
            (PHYS_END + 1, "phys_end_overflow"),
            (PHYS_KERNEL_START, "phys_kernel_start"),
            (PHYS_KERNEL_START - 1, "phys_kernel_before"),
            (0xFFFFFFFF, "phys_32bit_max"),
            (0x100000000, "phys_64bit_start"),
        ]

        for addr, desc in phys_addresses:
            self.add_seed(
                x0=addr,       # Physical address
                x1=0x1000,     # Size (4K page)
                x2=PROT_READ | PROT_WRITE,  # Permissions
                x3=0x0,
                description=f"physmem_{desc}"
            )

    def generate_protection_seeds(self):
        """Generate seeds that test memory protection level validation."""
        print("\n" + "="*100)
        print("MEMORY PROTECTION LEVEL SEEDS (Escalation Attempts)")
        print("="*100)

        # Protection level variations
        prot_levels = [
            (PROT_NONE, "prot_none"),
            (PROT_READ, "prot_read"),
            (PROT_WRITE, "prot_write"),
            (PROT_READ | PROT_WRITE, "prot_read_write"),
            (PROT_EXEC, "prot_exec"),
            (PROT_READ | PROT_WRITE | PROT_EXEC, "prot_rwx"),
            (PROT_KERNEL, "prot_kernel"),
            (0xFF, "prot_all_bits"),
            (0xFFFFFFFF, "prot_max_int32"),
        ]

        for prot, desc in prot_levels:
            self.add_seed(
                x0=PHYS_KERNEL_START,  # Try to map kernel memory
                x1=0x1000,
                x2=prot,  # Try escalated protections
                x3=0x0,
                description=f"prot_{desc}"
            )

    def generate_pte_seeds(self):
        """Generate seeds that test page table entry construction."""
        print("\n" + "="*100)
        print("PAGE TABLE ENTRY (PTE) FORGERY SEEDS")
        print("="*100)

        # PTE field combinations
        pte_patterns = [
            (PTE_VALID, "pte_valid"),
            (PTE_VALID | PTE_WRITABLE, "pte_valid_writable"),
            (PTE_VALID | PTE_WRITABLE | PTE_USER, "pte_user_writable"),
            (PTE_VALID | PTE_WRITABLE | PTE_EXEC, "pte_exec_writable"),
            (0xFFFFFFFFFFFFFFFF, "pte_all_bits"),
            ((1 << 63), "pte_high_bit"),
            ((1 << 32), "pte_32bit_overflow"),
        ]

        for pte, desc in pte_patterns:
            self.add_seed(
                x0=pte,
                x1=PHYS_KERNEL_START,
                x2=0x1000,
                x3=0x0,
                description=f"pte_{desc}"
            )

    def generate_page_count_seeds(self):
        """Generate seeds that test page count/size handling."""
        print("\n" + "="*100)
        print("PAGE COUNT/SIZE SEEDS (Overflow/Underflow)")
        print("="*100)

        # Page count variations
        page_counts = [
            (0x0, "pagecount_zero"),
            (0x1, "pagecount_one"),
            (0x1000, "pagecount_4k"),
            (HIB_MAX_PAGES - 1, "pagecount_max_minus_1"),
            (HIB_MAX_PAGES, "pagecount_max"),
            (HIB_MAX_PAGES + 1, "pagecount_overflow"),
            (0xFFFFFFFF, "pagecount_32bit_max"),
            (0x100000000, "pagecount_64bit_start"),
        ]

        for count, desc in page_counts:
            self.add_seed(
                x0=PHYS_BASE,
                x1=count,  # Page count
                x2=0x1000,
                x3=0x0,
                description=f"pages_{desc}"
            )

    def generate_handoff_seeds(self):
        """Generate seeds that test hibernation handoff page handling."""
        print("\n" + "="*100)
        print("HIBERNATION HANDOFF PAGE SEEDS")
        print("="*100)

        # Handoff page boundary tests
        for offset in [0x0, 0x1, 0xFFF, 0x1000, HIB_MAX_HANDOFF - 1, HIB_MAX_HANDOFF, HIB_MAX_HANDOFF + 1]:
            self.add_seed(
                x0=PHYS_BASE,
                x1=offset,  # Handoff page offset
                x2=PROT_READ | PROT_WRITE,
                x3=0x1,     # Operation: handoff
                description=f"handoff_offset_{offset:08x}"
            )

    def generate_iommu_seeds(self):
        """Generate seeds that test IOMMU descriptor parsing."""
        print("\n" + "="*100)
        print("IOMMU DESCRIPTOR PARSING SEEDS")
        print("="*100)

        # IOMMU descriptor variations
        iommu_descs = [
            (0x0, "desc_null"),
            (0x1000, "desc_valid_addr"),
            (PHYS_KERNEL_START, "desc_kernel_addr"),
            (PHYS_END, "desc_phys_end"),
            (PHYS_END + 0x1000, "desc_phys_overflow"),
            (0xFFFFFFFFFFFFFFFF, "desc_max_addr"),
        ]

        for desc_addr, desc_name in iommu_descs:
            self.add_seed(
                x0=desc_addr,  # IOMMU descriptor address
                x1=0x0,        # Size
                x2=0x0,        # Flags
                x3=0x2,        # Operation: IOMMU map
                description=f"iommu_{desc_name}"
            )

    def generate_compression_seeds(self):
        """Generate seeds that test compression/decompression."""
        print("\n" + "="*100)
        print("COMPRESSION/DECOMPRESSION SEEDS")
        print("="*100)

        # Compression size variations
        for compressed_size in [0x0, 0x1, 0x100, 0x1000, 0x10000, 0xFFFFFFFF]:
            self.add_seed(
                x0=0x1000,     # Uncompressed size
                x1=compressed_size,
                x2=0x0,        # Compression type
                x3=0x3,        # Operation: decompress
                description=f"compress_size_{compressed_size:08x}"
            )

    def generate_region_aliasing_seeds(self):
        """Generate seeds that test memory region aliasing/overlap."""
        print("\n" + "="*100)
        print("MEMORY REGION ALIASING SEEDS (Overlap Detection)")
        print("="*100)

        # Overlapping regions
        base_region = (PHYS_BASE, 0x1000)  # First region: 0x0-0x1000

        overlap_regions = [
            ((PHYS_BASE, 0x2000), "overlap_extend"),
            ((PHYS_BASE + 0x800, 0x1000), "overlap_partial"),
            ((PHYS_BASE + 0x1000, 0x1000), "overlap_adjacent"),
            ((PHYS_BASE - 0x1000, 0x2000), "overlap_before"),
        ]

        for (addr, size), desc in overlap_regions:
            self.add_seed(
                x0=addr,
                x1=size,
                x2=PROT_READ | PROT_WRITE,
                x3=0x0,
                description=f"alias_{desc}"
            )

    def generate_kernel_mapping_seeds(self):
        """Generate seeds that test kernel memory mapping attempts."""
        print("\n" + "="*100)
        print("KERNEL MEMORY MAPPING SEEDS (Bypass Attempts)")
        print("="*100)

        # Kernel memory mapping attempts
        kernel_addrs = [
            (PHYS_KERNEL_START, "kernel_base"),
            (PHYS_KERNEL_START - 0x1000, "kernel_before"),
            (PHYS_KERNEL_START + 0x1000, "kernel_offset"),
            (0xFFFFFF8000000000, "kernel_virtual"),  # Typical kernel VA
        ]

        for addr, desc in kernel_addrs:
            self.add_seed(
                x0=addr,
                x1=0x1000,
                x2=0xFF,  # All permissions
                x3=0x0,
                description=f"kernel_{desc}"
            )

    def generate_all(self):
        """Generate all semantic seeds."""
        print("\n" + "="*100)
        print("SPTM HIBERNATION MAPPING SEMANTIC SEED GENERATOR")
        print("Targets: Kernel memory access, HIB image bypass, PTE forgery")
        print("="*100)

        self.generate_header_seeds()
        self.generate_physmem_seeds()
        self.generate_protection_seeds()
        self.generate_pte_seeds()
        self.generate_page_count_seeds()
        self.generate_handoff_seeds()
        self.generate_iommu_seeds()
        self.generate_compression_seeds()
        self.generate_region_aliasing_seeds()
        self.generate_kernel_mapping_seeds()

        self.print_summary()

    def print_summary(self):
        """Print summary of generated seeds."""
        print("\n" + "="*100)
        print(f"SUMMARY: Generated {self.seed_count} hibernation semantic seeds")
        print("="*100)
        print(f"\nOutput directory: {self.output_dir}")
        print(f"\nSeeds by category:")
        print(f"  - HIB header validation: 6")
        print(f"  - Physical memory boundaries: 9")
        print(f"  - Memory protection escalation: 9")
        print(f"  - Page table entry (PTE): 7")
        print(f"  - Page count/size: 8")
        print(f"  - Handoff pages: 7")
        print(f"  - IOMMU descriptors: 6")
        print(f"  - Compression/decompression: 6")
        print(f"  - Memory region aliasing: 4")
        print(f"  - Kernel memory mapping: 4")
        print(f"\nUsage:")
        print(f"  afl-fuzz -U -m none -i {self.output_dir} -o /tmp/hib_out -V 600 -- \\")
        print(f"    python3 scripts/sptm/sptm_fuzz_afl.py sptm.bin @@")
        print(f"\nExpected outcomes:")
        print(f"  ✓ Crashes in physical memory validation")
        print(f"  ✓ Kernel memory access bypass")
        print(f"  ✓ PTE forgery success")
        print(f"  ✓ Memory region aliasing")
        print("="*100 + "\n")

if __name__ == "__main__":
    output_dir = str(Path(__file__).resolve().parent / "hibernation_seeds")

    generator = HibernationSeedGenerator(output_dir)
    generator.generate_all()

    print("✅ Hibernation semantic seeds generated successfully!")
    print(f"📁 Seeds saved to: {output_dir}")
    print(f"📊 Total seeds: {generator.seed_count}")
