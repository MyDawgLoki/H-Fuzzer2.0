"""System-register stub for Unicorn (Apple secure-firmware emulation).

Real Apple secure-firmware code (SPTM, SEP, etc.) reads/writes system
registers Unicorn's generic ARM64 CPU model either has no model for at all
(Apple's vendor-reserved "IMPLEMENTATION DEFINED" encoding space, CRn == 11
or CRn == 15 -- APRR, GXF, SPTM/TXM-specific control registers) or only
permits from a specific exception level Unicorn isn't actually configured
to be running at (e.g. TPIDR_EL2 -- a perfectly standard register, but
this harness has no real EL2 context set up, no MMU/TTBR state, nothing
-- it's a bare, privilege-less emulation). Either case traps identically:
executing the MRS/MSR for real raises UC_ERR_EXCEPTION (Unhandled CPU
exception) and halts emulation immediately, usually within the first few
dozen instructions of any real entry point.

Given this harness doesn't model real exception-level/MMU state at all,
there's no principled way to decide "this register access would have been
legitimate at the real privilege level" from inside the emulation -- so,
install_sysreg_stub_hook() stubs *every* register-form MRS/MSR
unconditionally, before Unicorn executes it for real:
  - MRS (read) into a GP register: writes back a stub value (0 by default)
    and skips the real instruction.
  - MSR (write) from a GP register: silently discards the write and skips
    the real instruction.

This is the same technique pac_strip.py uses for pointer-authentication
instructions (intercept-and-redirect PC from inside a code hook, which
pac_strip also applies unconditionally to every PAC instruction rather
than selectively), applied to a different ARM64 instruction class. Like
pac_strip, this makes emulation able to proceed past code that would
otherwise be unemulatable at all, but it means every one of these
registers reads back a fixed stub value rather than whatever real
hardware state they'd actually hold -- any finding that depends on
specific register contents (vs. just "does this code path run without
crashing") needs independent confirmation, not treated as proof.
"""
import struct

try:
    from unicorn import UC_HOOK_CODE
    from unicorn.arm64_const import UC_ARM64_REG_PC, UC_ARM64_REG_X0, UC_ARM64_REG_XZR
except ImportError:
    UC_HOOK_CODE = UC_ARM64_REG_PC = UC_ARM64_REG_X0 = UC_ARM64_REG_XZR = None

def _xreg(n):
    if n == 31:
        return UC_ARM64_REG_XZR
    if not 0 <= n <= 30:
        raise ValueError(f"not a general-purpose Xn register: {n}")
    return UC_ARM64_REG_X0 + n


def decode_sysreg_access(word):
    """Returns (is_write, op0, op1, crn, crm, op2, rt) for an MRS/MSR
    (register-form) system-register access instruction, or None for
    anything else. Verified bit-for-bit against a real SPTM instruction
    (`mrs x8, s3_6_c15_c8_0`, word 0xd53ef808) decoded independently by
    capstone -- every field matched."""
    # Fixed 11-bit prefix for the "System register move" instruction class.
    if (word >> 21) != 0b11010101001:
        return None
    is_write = ((word >> 20) & 1) == 0   # L bit: 1 = MRS (read), 0 = MSR (write)
    op0 = ((word >> 19) & 1) + 2         # o0 bit; op0 is always 2 or 3
    op1 = (word >> 16) & 0x7
    crn = (word >> 12) & 0xF
    crm = (word >> 8) & 0xF
    op2 = (word >> 5) & 0x7
    rt = word & 0x1F
    return (is_write, op0, op1, crn, crm, op2, rt)


def install_sysreg_stub_hook(uc, verbose=False, stub_value=0):
    """Installs a UC_HOOK_CODE hook that intercepts every register-form
    MRS/MSR before Unicorn executes it for real, stubs it out, and
    redirects PC past it -- writing PC from inside a code hook redirects
    Unicorn's dispatch loop, so the original (trapping) instruction is
    never actually executed. Returns a stats dict with a running 'stubbed'
    count and a per-register access tally, useful for confirming the hook
    is firing and for seeing which registers real code actually touches."""
    if UC_HOOK_CODE is None:
        raise RuntimeError("unicorn is not installed")
    stats = {"stubbed": 0, "registers": {}}

    def hook(uc, address, size, user_data):
        word = struct.unpack("<I", bytes(uc.mem_read(address, 4)))[0]
        decoded = decode_sysreg_access(word)
        if decoded is None:
            return
        is_write, op0, op1, crn, crm, op2, rt = decoded

        name = f"s{op0}_{op1}_c{crn}_c{crm}_{op2}"
        stats["registers"][name] = stats["registers"].get(name, 0) + 1
        stats["stubbed"] += 1

        if not is_write and rt != 31:
            uc.reg_write(_xreg(rt), stub_value)
        # MSR (write): discard silently -- nothing to write back.
        uc.reg_write(UC_ARM64_REG_PC, address + 4)

        if verbose:
            kind = "MSR" if is_write else "MRS"
            print(f"[sysreg_stub] {kind} {name} at {address:#x} (x{rt}) -> stubbed")

    uc.hook_add(UC_HOOK_CODE, hook)
    return stats
