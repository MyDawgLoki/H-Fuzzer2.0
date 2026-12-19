"""Pointer-authentication (ARMv8.3 PAC) stripping hook for Unicorn.

Apple's arm64e binaries sign code pointers (stub islands, vtables, ObjC
method caches, ...) with a secret key that exists only in real Apple
silicon. No emulator can reproduce that key, so when Unicorn actually
executes a BRAA/BRAB/BLRAA/BLRAB/RETAA/RETAB ("authenticate-then-branch")
instruction, it authenticates against the wrong key -- and by PAC's whole
design, a bad signature must never silently resolve to the real address,
so the instruction lands on a poisoned, non-canonical pointer instead.
That's the UC_ERR_FETCH_UNMAPPED crash on a huge garbage PC value this
module exists to get past.

install_pac_strip_hook() intercepts exactly those instructions before
Unicorn executes them for real, and performs the "authenticate" step as a
no-op instead: mask off the signature bits and jump to the real address
underneath, exactly as if the signature had verified.

This makes emulation able to proceed, but it means PAC is no longer
enforced at all here -- a signature a real device would reject (because
memory was tampered with, a vtable corrupted, etc.) is silently accepted.
Any crash this harness finds past this point needs independent
confirmation on real hardware (or a PAC-aware platform) before it means
anything as a genuine finding; this hook is for exploration/triage, not
proof.
"""
import struct

try:
    from unicorn import UC_HOOK_CODE
    from unicorn.arm64_const import UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_X0
except ImportError:
    UC_HOOK_CODE = UC_ARM64_REG_PC = UC_ARM64_REG_LR = UC_ARM64_REG_X0 = None

# Keep the low 48 bits (standard arm64 canonical VA width), drop whatever
# PAC signature/TBI byte lives above that. If a target genuinely uses a
# wider VA space this would need adjusting, but every address seen in this
# target's own segments and shared-cache mappings comfortably fits in 48 bits.
VA_MASK = 0x0000FFFFFFFFFFFF


def _xreg(n):
    if not 0 <= n <= 30:
        raise ValueError(f"not a general-purpose Xn register: {n}")
    return UC_ARM64_REG_X0 + n


def decode_pac_branch(word):
    """Returns (kind, rn, is_link, is_ret) for a PAC authenticate-and-branch
    instruction (BRAA/BRAB/BLRAA/BLRAB and their Z/zero-modifier forms,
    RETAA/RETAB), or None for anything else -- including the plain,
    unauthenticated BR/BLR/RET/ERET/DRPS siblings, which need no help and
    must execute normally."""
    if (word >> 25) & 0x7F != 0b1101011:
        return None

    # ARM8.3 PAC encoding: branch instructions use bits [24:21] to distinguish
    # Plain branches (BR/BLR/RET): [24:21] = 0010 (opc=2), [20:16]=11111, [15:10]=000000
    # PAC branches: [24:21] = 0010 (opc=2), [20:16]=11111, [15:10] in {000010, 000011}
    #            or [24:21] = 0000/0001 (opc=0/1), [20:16]=Rn, [15:10] in {000010, 000011}

    opc = (word >> 21) & 0x7  # top 3 bits of [24:21] group
    rn = (word >> 5) & 0x1F
    rm = word & 0x1F
    op3 = (word >> 10) & 0x3F  # bits [15:10] distinguish PAC from plain

    # Only bits [15:10] = 000010 or 000011 indicate PAC (authenticated) variants
    if op3 not in (0b000010, 0b000011):
        return None  # plain BR/BLR/RET/ERET/DRPS

    key = "A" if op3 == 0b000010 else "B"

    # opc [2:0] tells us the specific instruction within PAC group
    if opc == 0b000:
        return (f"BRA{key}" + ("Z" if rm == 0b11111 else ""), rn, False, False)
    if opc == 0b001:
        return (f"BLRA{key}" + ("Z" if rm == 0b11111 else ""), rn, True, False)
    if opc == 0b010:
        return (f"RETA{key}", 30, False, True)  # always operates on LR (X30)

    return None  # Other opcodes not relevant in userland


def install_pac_strip_hook(uc, verbose=False):
    """Installs a UC_HOOK_CODE hook that intercepts every PAC
    authenticate-and-branch instruction before Unicorn executes it for
    real, and instead writes PC straight to the signature-stripped target
    (and LR, for the *link* forms) -- writing PC from inside a code hook
    redirects Unicorn's dispatch loop, so the original (mis-authenticating)
    instruction is never actually executed. Returns a stats dict with a
    running 'stripped' count, useful for confirming the hook is firing."""
    if UC_HOOK_CODE is None:
        raise RuntimeError("unicorn is not installed")
    stats = {"stripped": 0}

    call_count = [0]  # Track hook invocations

    def hook(uc, address, size, user_data):
        call_count[0] += 1
        word = struct.unpack("<I", bytes(uc.mem_read(address, 4)))[0]


        decoded = decode_pac_branch(word)
        if decoded is None:
            return
        kind, rn, is_link, is_ret = decoded
        src_reg = UC_ARM64_REG_LR if is_ret else _xreg(rn)
        raw = uc.reg_read(src_reg)
        target = raw & VA_MASK
        if is_link:
            uc.reg_write(UC_ARM64_REG_LR, address + 4)
        uc.reg_write(UC_ARM64_REG_PC, target)
        stats["stripped"] += 1
        if verbose:
            print(f"[pac_strip] {kind} at {address:#x}: {raw:#x} -> {target:#x}")

    uc.hook_add(UC_HOOK_CODE, hook)
    return stats
