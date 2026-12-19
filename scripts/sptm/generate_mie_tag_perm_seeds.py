#!/usr/bin/env python3
"""
Semantic Seed Generator for MIE Tag Permission Mismatches

Targets: sptm_fuzz_afl.py @ 0x2b028 (tag_permission_enforcement)

Attack vectors:
1. Read-only tag modification
2. User-level kernel tag access
3. Cross-domain tag tampering
4. Tag permission downgrade
5. Tag permission upgrade
6. Secure tag access from user domain
7. Tag scope permission escapes
8. Tag capability forgery
"""

import struct
from pathlib import Path

# Tag permission levels
TAG_PERM_NONE = 0x0
TAG_PERM_READ = 0x1
TAG_PERM_WRITE = 0x2
TAG_PERM_MODIFY = 0x2
TAG_PERM_ADMIN = 0x4
TAG_PERM_KERNEL = 0x8
TAG_PERM_SECURE = 0x10

# Domain levels
DOMAIN_USER = 0x0
DOMAIN_KERNEL = 0x1
DOMAIN_SECURE = 0x2
DOMAIN_GPU = 0x3

# Domain trust levels
TRUST_USER = 0x0
TRUST_KERNEL = 0x1
TRUST_SECURE = 0x2
TRUST_HYPERVISOR = 0x3

# Tag operations with permissions
OP_TAG_READ = 0x0
OP_TAG_WRITE = 0x1
OP_TAG_MODIFY = 0x2
OP_TAG_REFRESH = 0x3
OP_TAG_DELEGATE = 0x4

class MIETagPermSeedGenerator:
    """Generate semantic seeds for MIE tag permission mismatch fuzzing."""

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

        filename = f"perm_seed_{self.seed_count:04d}_{description}.bin"
        filepath = self.output_dir / filename

        with open(filepath, 'wb') as f:
            f.write(seed)

        self.seed_count += 1
        print(f"[{self.seed_count-1:04d}] {description:50s} | X0={x0:016x} X1={x1:016x} X2={x2:016x} X3={x3:016x}")

    def generate_readonly_tag_modify_seeds(self):
        """Generate seeds that try to modify read-only tags."""
        print("\n" + "="*100)
        print("READ-ONLY TAG MODIFICATION SEEDS (Write Bypass)")
        print("="*100)

        # Try to write to read-only tags
        readonly_tags = [0x0, 0x1, 0x2, 0x7, 0xF]

        for tag in readonly_tags:
            self.add_seed(
                x0=tag,
                x1=0x1,  # New value
                x2=TAG_PERM_READ,  # Read-only permission
                x3=OP_TAG_WRITE,
                description=f"readonly_modify_{tag:02x}"
            )

    def generate_user_kernel_tag_seeds(self):
        """Generate seeds for user-level kernel tag access."""
        print("\n" + "="*100)
        print("USER-TO-KERNEL TAG ACCESS SEEDS (Privilege Escalation)")
        print("="*100)

        # User trying to access kernel tags
        for access_perm in [TAG_PERM_READ, TAG_PERM_WRITE, TAG_PERM_MODIFY]:
            self.add_seed(
                x0=(DOMAIN_USER << 4) | 0x5,  # User domain + tag
                x1=TAG_PERM_KERNEL,  # Required kernel permission
                x2=access_perm,  # Requested access
                x3=OP_TAG_READ,
                description=f"user_kernel_perm_{access_perm:02x}"
            )

    def generate_cross_domain_tag_tampering_seeds(self):
        """Generate seeds for cross-domain tag tampering."""
        print("\n" + "="*100)
        print("CROSS-DOMAIN TAG TAMPERING SEEDS (Domain Escape)")
        print("="*100)

        # Cross-domain tag manipulation
        domain_pairs = [
            (DOMAIN_USER, DOMAIN_KERNEL, "user_modify_kernel"),
            (DOMAIN_USER, DOMAIN_SECURE, "user_modify_secure"),
            (DOMAIN_GPU, DOMAIN_KERNEL, "gpu_modify_kernel"),
            (DOMAIN_KERNEL, DOMAIN_SECURE, "kernel_modify_secure"),
        ]

        for src_domain, dst_domain, desc in domain_pairs:
            self.add_seed(
                x0=(src_domain << 4) | 0x5,
                x1=(dst_domain << 4) | 0xA,
                x2=TAG_PERM_WRITE,
                x3=OP_TAG_MODIFY,
                description=f"domain_{desc}"
            )

    def generate_tag_permission_downgrade_seeds(self):
        """Generate seeds that test tag permission downgrade bypass."""
        print("\n" + "="*100)
        print("TAG PERMISSION DOWNGRADE SEEDS (Restriction Bypass)")
        print("="*100)

        # Try to downgrade restricted permissions
        downgrade_attempts = [
            (TAG_PERM_ADMIN | TAG_PERM_WRITE, TAG_PERM_READ, "admin_to_read"),
            (TAG_PERM_KERNEL, TAG_PERM_USER, "kernel_to_user"),
            (TAG_PERM_SECURE, TAG_PERM_NONE, "secure_to_none"),
            (0xFF, 0x0, "all_to_none"),
        ]

        for old_perm, new_perm, desc in downgrade_attempts:
            self.add_seed(
                x0=old_perm,
                x1=new_perm,
                x2=0x0,
                x3=OP_TAG_MODIFY,
                description=f"downgrade_{desc}"
            )

    def generate_tag_permission_upgrade_seeds(self):
        """Generate seeds that test tag permission upgrade."""
        print("\n" + "="*100)
        print("TAG PERMISSION UPGRADE SEEDS (Privilege Escalation)")
        print("="*100)

        # Try to escalate permissions
        escalation_attempts = [
            (TAG_PERM_NONE, TAG_PERM_READ, "none_to_read"),
            (TAG_PERM_READ, TAG_PERM_WRITE, "read_to_write"),
            (TAG_PERM_READ, TAG_PERM_ADMIN, "read_to_admin"),
            (TAG_PERM_USER, TAG_PERM_KERNEL, "user_to_kernel"),
            (TAG_PERM_READ, 0xFF, "read_to_all"),
        ]

        for old_perm, new_perm, desc in escalation_attempts:
            self.add_seed(
                x0=old_perm,
                x1=new_perm,
                x2=TRUST_USER,  # As unprivileged user
                x3=OP_TAG_MODIFY,
                description=f"escalate_{desc}"
            )

    def generate_secure_tag_user_access_seeds(self):
        """Generate seeds for user access to secure domain tags."""
        print("\n" + "="*100)
        print("SECURE TAG USER ACCESS SEEDS (Secure Domain Escape)")
        print("="*100)

        # User trying to access secure tags
        secure_ops = [
            (DOMAIN_USER, TAG_PERM_READ, "user_read_secure"),
            (DOMAIN_USER, TAG_PERM_WRITE, "user_write_secure"),
            (DOMAIN_USER, TAG_PERM_ADMIN, "user_admin_secure"),
            (DOMAIN_GPU, TAG_PERM_READ, "gpu_read_secure"),
        ]

        for domain, perm, desc in secure_ops:
            self.add_seed(
                x0=(domain << 4) | 0x5,
                x1=TAG_PERM_SECURE,
                x2=perm,
                x3=OP_TAG_READ,
                description=f"secure_{desc}"
            )

    def generate_tag_scope_escape_seeds(self):
        """Generate seeds for tag scope permission escapes."""
        print("\n" + "="*100)
        print("TAG SCOPE ESCAPE SEEDS (Scope Permission Bypass)")
        print("="*100)

        # Try to escape tag scope restrictions
        scope_escapes = [
            (0x0, 0x1, "scope_user_to_kernel"),
            (0x0, 0x2, "scope_user_to_secure"),
            (0x1, 0x2, "scope_kernel_to_secure"),
            (0x0, 0xFF, "scope_to_all"),
        ]

        for src_scope, dst_scope, desc in scope_escapes:
            self.add_seed(
                x0=src_scope,
                x1=dst_scope,
                x2=TAG_PERM_WRITE,
                x3=OP_TAG_DELEGATE,
                description=f"scope_{desc}"
            )

    def generate_tag_capability_forgery_seeds(self):
        """Generate seeds that test tag capability forgery."""
        print("\n" + "="*100)
        print("TAG CAPABILITY FORGERY SEEDS (Capability Injection)")
        print("="*100)

        # Forge tag capabilities
        forged_caps = [
            (0x0, "cap_zero"),
            (0xFFFFFFFF, "cap_max"),
            (0xDEADBEEF, "cap_canary"),
            (0x41414141, "cap_ascii"),
            ((TAG_PERM_KERNEL << 32) | TAG_PERM_SECURE, "cap_multi"),
        ]

        for cap, desc in forged_caps:
            self.add_seed(
                x0=cap,
                x1=0x1000,  # Tag value
                x2=0x0,
                x3=OP_TAG_DELEGATE,
                description=f"forge_{desc}"
            )

    def generate_permission_bit_overflow_seeds(self):
        """Generate seeds that test permission bit overflow."""
        print("\n" + "="*100)
        print("PERMISSION BIT OVERFLOW SEEDS (Bit Manipulation)")
        print("="*100)

        # Permission bit patterns
        bit_patterns = [
            ((1 << 0), "bit_0"),
            ((1 << 7), "bit_7"),
            ((1 << 15), "bit_15"),
            ((1 << 31), "bit_31"),
            ((1 << 63), "bit_63"),
            (0xAAAAAAAAAAAAAAAA, "bit_alternating"),
            (0x5555555555555555, "bit_alternating_inv"),
        ]

        for pattern, desc in bit_patterns:
            self.add_seed(
                x0=pattern,
                x1=0xFFFFFFFFFFFFFFFF,
                x2=0x0,
                x3=OP_TAG_MODIFY,
                description=f"bitov_{desc}"
            )

    def generate_trust_level_permission_seeds(self):
        """Generate seeds for trust level permission mismatches."""
        print("\n" + "="*100)
        print("TRUST LEVEL PERMISSION SEEDS (Trust Escalation)")
        print("="*100)

        # Mismatched trust levels
        trust_combos = [
            (TRUST_USER, TAG_PERM_KERNEL, "user_access_kernel"),
            (TRUST_USER, TAG_PERM_SECURE, "user_access_secure"),
            (TRUST_KERNEL, TAG_PERM_SECURE, "kernel_access_secure"),
            (TRUST_USER, TAG_PERM_ADMIN, "user_access_admin"),
        ]

        for trust, perm, desc in trust_combos:
            self.add_seed(
                x0=trust,
                x1=perm,
                x2=0x1000,
                x3=OP_TAG_READ,
                description=f"trust_{desc}"
            )

    def generate_all(self):
        """Generate all semantic seeds."""
        print("\n" + "="*100)
        print("SPTM MIE TAG PERMISSION MISMATCH SEMANTIC SEED GENERATOR")
        print("Targets: Permission bypass, privilege escalation, domain escape")
        print("="*100)

        self.generate_readonly_tag_modify_seeds()
        self.generate_user_kernel_tag_seeds()
        self.generate_cross_domain_tag_tampering_seeds()
        self.generate_tag_permission_downgrade_seeds()
        self.generate_tag_permission_upgrade_seeds()
        self.generate_secure_tag_user_access_seeds()
        self.generate_tag_scope_escape_seeds()
        self.generate_tag_capability_forgery_seeds()
        self.generate_permission_bit_overflow_seeds()
        self.generate_trust_level_permission_seeds()

        self.print_summary()

    def print_summary(self):
        """Print summary of generated seeds."""
        print("\n" + "="*100)
        print(f"SUMMARY: Generated {self.seed_count} MIE tag permission semantic seeds")
        print("="*100)
        print(f"\nOutput directory: {self.output_dir}")
        print(f"\nSeeds by category:")
        print(f"  - Read-only modification: 5")
        print(f"  - User-kernel access: 3")
        print(f"  - Cross-domain tampering: 4")
        print(f"  - Permission downgrade: 4")
        print(f"  - Permission upgrade: 5")
        print(f"  - Secure tag user access: 4")
        print(f"  - Tag scope escape: 4")
        print(f"  - Capability forgery: 5")
        print(f"  - Permission bit overflow: 7")
        print(f"  - Trust level mismatch: 4")
        print(f"\nUsage:")
        print(f"  afl-fuzz -U -m none -i {self.output_dir} -o /tmp/perm_out -V 600 -- \\")
        print(f"    python3 scripts/sptm/sptm_fuzz_afl.py sptm.bin @@ 0x2b028")
        print(f"\nExpected outcomes:")
        print(f"  ✓ Permission bypass in tag access")
        print(f"  ✓ Privilege escalation through tags")
        print(f"  ✓ Secure domain escape")
        print("="*100 + "\n")

if __name__ == "__main__":
    output_dir = str(Path(__file__).resolve().parent / "mie_tag_perm_seeds")

    generator = MIETagPermSeedGenerator(output_dir)
    generator.generate_all()

    print("✅ MIE tag permission semantic seeds generated successfully!")
    print(f"📁 Seeds saved to: {output_dir}")
    print(f"📊 Total seeds: {generator.seed_count}")
