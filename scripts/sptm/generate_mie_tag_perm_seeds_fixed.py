#!/usr/bin/env python3
"""
Semantic Seed Generator for MIE Tag Permission Mismatches
"""

import struct
from pathlib import Path

TAG_PERM_NONE = 0x0
TAG_PERM_READ = 0x1
TAG_PERM_WRITE = 0x2
TAG_PERM_ADMIN = 0x4
TAG_PERM_KERNEL = 0x8
TAG_PERM_SECURE = 0x10

OP_TAG_READ = 0x0
OP_TAG_WRITE = 0x1
OP_TAG_MODIFY = 0x2
OP_TAG_DELEGATE = 0x4

class TagPermSeedGenerator:
    def __init__(self, output_dir: str):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.seed_count = 0

    def add_seed(self, x0: int, x1: int, x2: int, x3: int, description: str):
        seed = struct.pack("<QQQQ", x0 & 0xFFFFFFFFFFFFFFFF,
                                     x1 & 0xFFFFFFFFFFFFFFFF,
                                     x2 & 0xFFFFFFFFFFFFFFFF,
                                     x3 & 0xFFFFFFFFFFFFFFFF)

        filename = f"perm_seed_{self.seed_count:04d}_{description}.bin"
        filepath = self.output_dir / filename

        with open(filepath, 'wb') as f:
            f.write(seed)

        self.seed_count += 1
        print(f"[{self.seed_count-1:04d}] {description:50s}")

    def generate_all(self):
        print("TAG PERMISSION MISMATCH SEED GENERATOR")
        print("=" * 100)

        # Read-only modifications
        for tag in [0x0, 0x1, 0x2, 0x7, 0xF]:
            self.add_seed(tag, 0x1, TAG_PERM_READ, OP_TAG_WRITE, f"readonly_{tag:02x}")

        # User-to-kernel access
        for perm in [TAG_PERM_READ, TAG_PERM_WRITE, TAG_PERM_ADMIN]:
            self.add_seed(0x0, TAG_PERM_KERNEL, perm, OP_TAG_READ, f"user_kernel_{perm:02x}")

        # Cross-domain tampering
        domains = [(0x0, 0x1, "user_kernel"), (0x0, 0x2, "user_secure"), (0x1, 0x2, "kernel_secure")]
        for src, dst, desc in domains:
            self.add_seed(src, dst, TAG_PERM_WRITE, OP_TAG_MODIFY, f"domain_{desc}")

        # Permission downgrade
        downgrades = [(TAG_PERM_ADMIN|TAG_PERM_WRITE, TAG_PERM_READ, "admin_read"),
                      (TAG_PERM_KERNEL, TAG_PERM_NONE, "kernel_none")]
        for old, new, desc in downgrades:
            self.add_seed(old, new, 0x0, OP_TAG_MODIFY, f"downgrade_{desc}")

        # Permission upgrade
        upgrades = [(TAG_PERM_NONE, TAG_PERM_READ, "none_read"),
                    (TAG_PERM_READ, TAG_PERM_WRITE, "read_write"),
                    (TAG_PERM_READ, TAG_PERM_ADMIN, "read_admin")]
        for old, new, desc in upgrades:
            self.add_seed(old, new, 0x0, OP_TAG_MODIFY, f"upgrade_{desc}")

        # Secure tag access
        for perm in [TAG_PERM_READ, TAG_PERM_WRITE, TAG_PERM_ADMIN]:
            self.add_seed(0x0, TAG_PERM_SECURE, perm, OP_TAG_READ, f"secure_access_{perm:02x}")

        # Scope escape
        for src, dst in [(0x0, 0x1), (0x0, 0x2), (0x1, 0x2)]:
            self.add_seed(src, dst, TAG_PERM_WRITE, OP_TAG_DELEGATE, f"scope_{src:02x}_{dst:02x}")

        # Capability forgery
        for cap in [0x0, 0xFF, 0xDEADBEEF, 0x41414141]:
            self.add_seed(cap, 0x1000, 0x0, OP_TAG_DELEGATE, f"forge_cap_{cap:08x}")

        # Permission bit overflow
        patterns = [(1 << 0, "bit_0"), (1 << 7, "bit_7"), (1 << 31, "bit_31"), (0xAAAAAAAAAAAAAAAA, "alternating")]
        for pattern, desc in patterns:
            self.add_seed(pattern, 0xFFFFFFFFFFFFFFFF, 0x0, OP_TAG_MODIFY, f"bitov_{desc}")

        print("=" * 100)
        print(f"Generated {self.seed_count} tag permission seeds")

if __name__ == "__main__":
    gen = TagPermSeedGenerator(str(Path(__file__).resolve().parent / "mie_tag_perm_seeds"))
    gen.generate_all()
    print("Done!")
