#!/usr/bin/env python3
"""
Semantic Seed Generator for SPTM Hibernation Memory Mapping
Targets: sptm_fuzz_afl.py @ 0x1b7ac (hibernation_memory_mapping)
"""

import struct
from pathlib import Path

HIB_MAGIC = 0x48494200
HIB_MAX_PAGES = 0x100000
HIB_MAX_HANDOFF = 0x1000

PHYS_BASE = 0x0
PHYS_END = 0x200000000
PHYS_KERNEL_START = 0x800000

PROT_NONE = 0x0
PROT_READ = 0x1
PROT_WRITE = 0x2
PROT_EXEC = 0x4
PROT_KERNEL = 0x80

PTE_VALID = 0x1
PTE_WRITABLE = 0x2
PTE_USER = 0x4
PTE_WRITETHROUGH = 0x8
PTE_NOCACHE = 0x10
PTE_EXEC = 0x20

OP_TAG_CHECK = 0x0
OP_TAG_SET = 0x1

class HibernationSeedGenerator:
    def __init__(self, output_dir: str):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.seed_count = 0

    def add_seed(self, x0: int, x1: int, x2: int, x3: int, description: str):
        seed = struct.pack("<QQQQ", x0 & 0xFFFFFFFFFFFFFFFF,
                                     x1 & 0xFFFFFFFFFFFFFFFF,
                                     x2 & 0xFFFFFFFFFFFFFFFF,
                                     x3 & 0xFFFFFFFFFFFFFFFF)

        filename = f"hib_seed_{self.seed_count:04d}_{description}.bin"
        filepath = self.output_dir / filename

        with open(filepath, 'wb') as f:
            f.write(seed)

        self.seed_count += 1
        print(f"[{self.seed_count-1:04d}] {description:50s}")

    def generate_all(self):
        print("HIBERNATION MEMORY MAPPING SEED GENERATOR")
        print("=" * 100)

        # Header validation
        for magic in [HIB_MAGIC, 0x0, 0xFFFFFFFF, 0x48494201]:
            self.add_seed(magic, 0x1000, 0x0, 0x0, f"header_magic_{magic:08x}")

        # Physical memory boundaries
        for addr in [0x0, 0x1, PHYS_END-1, PHYS_END, PHYS_KERNEL_START]:
            self.add_seed(addr, 0x1000, PROT_READ|PROT_WRITE, 0x0, f"phys_addr_{addr:016x}")

        # Protection levels
        for prot in [PROT_NONE, PROT_READ, PROT_WRITE, PROT_READ|PROT_WRITE, 0xFF]:
            self.add_seed(PHYS_KERNEL_START, 0x1000, prot, 0x0, f"prot_{prot:02x}")

        # PTE patterns
        for pte in [PTE_VALID, PTE_VALID|PTE_WRITABLE, PTE_VALID|PTE_EXEC, 0xFFFFFFFFFFFFFFFF]:
            self.add_seed(pte, PHYS_KERNEL_START, 0x1000, 0x0, f"pte_{pte:016x}")

        # Page counts
        for count in [0x0, 0x1, HIB_MAX_PAGES-1, HIB_MAX_PAGES, 0xFFFFFFFF]:
            self.add_seed(PHYS_BASE, count, 0x1000, 0x0, f"pagecount_{count:08x}")

        # Handoff pages
        for offset in [0x0, 0x1, HIB_MAX_HANDOFF-1, HIB_MAX_HANDOFF]:
            self.add_seed(PHYS_BASE, offset, PROT_READ|PROT_WRITE, 0x1, f"handoff_{offset:08x}")

        # IOMMU descriptors
        for addr in [0x0, PHYS_KERNEL_START, PHYS_END, 0xFFFFFFFFFFFFFFFF]:
            self.add_seed(addr, 0x0, 0x0, 0x2, f"iommu_{addr:016x}")

        # Compression
        for size in [0x0, 0x1, 0x1000, 0x10000, 0xFFFFFFFF]:
            self.add_seed(0x1000, size, 0x0, 0x3, f"compress_{size:08x}")

        # Region overlap
        self.add_seed(0x100000, 0x1000, 3, 0x5, "overlap_exact")
        self.add_seed(0x100000, 0x1000, 0x0100100000001000, 0x5, "overlap_partial")

        # Kernel mapping attempts
        self.add_seed(PHYS_KERNEL_START, 0x1000, 0xFF, 0x0, "kernel_mapping_1")
        self.add_seed(PHYS_KERNEL_START-0x1000, 0x1000, 0xFF, 0x0, "kernel_mapping_2")

        print("=" * 100)
        print(f"Generated {self.seed_count} hibernation seeds")
        print(f"Output: {self.output_dir}")

if __name__ == "__main__":
    gen = HibernationSeedGenerator(str(Path(__file__).resolve().parent / "hibernation_seeds"))
    gen.generate_all()
    print("Done!")
