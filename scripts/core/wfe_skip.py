"""WFE (Wait For Event) spin-loop skip for Unicorn.

Real ARM64 multi-core kernel/firmware code uses `wfe` as a low-power
spin-wait: "sleep until another core sends an event (SEV) because some
shared condition changed". Confirmed in this project's SPTM target: a
spinlock/completion-wait idiom of exactly `wfe` followed by an
unconditional branch back to that same `wfe` (e.g. 0xfffffff027104fb0:
`wfe` / 0xfffffff027104fb4: `b 0xfffffff027104fb0`) -- real hardware
relies on another core eventually executing `sev` once the condition
this core is waiting on becomes true, which naturally resumes execution
just past the `wfe`.

This harness only ever emulates one core. No other core -- real or
virtual -- will ever issue that `sev`, so Unicorn's own (effectively
no-op) handling of `wfe` means this loop spins forever: confirmed via a
direct unbounded test (timeout=0, count=0) that execution never returns
on its own.

install_wfe_skip_hook() intercepts execution at a `wfe` instruction, and
if the very next instruction is an unconditional branch back to that same
`wfe` (the self-spinning idiom this was built from), treats it exactly as
if the event had just arrived: skips both instructions and lets execution
fall through to whatever comes after the branch. A `wfe` that is NOT
immediately followed by a branch back to itself is left alone (some wfe
uses are a single wait-then-proceed, not a spin, and don't need this).

Like sysreg_stub.py/pac_strip.py's stubs, this is a shortcut that makes
emulation able to proceed at all, not a faithful model of real multi-core
synchronization -- any finding downstream of a skipped wfe-spin needs
independent confirmation, same caveat as the rest of this harness's hooks.
"""
import struct


def install_wfe_skip_hook(uc, verbose=False):
    """Installs a UC_HOOK_CODE hook that detects `wfe` immediately
    followed by an unconditional `b` back to itself, and skips past both
    instructions instead of letting Unicorn spin on them forever. Returns
    a stats dict with a running 'skipped' count."""
    from unicorn import UC_HOOK_CODE
    from unicorn.arm64_const import UC_ARM64_REG_PC

    stats = {"skipped": 0}
    checked = {}  # address -> bool, memoized: does this wfe self-spin?

    def is_wfe(word):
        return word == 0xD503205F  # `wfe`, fixed encoding, no operands

    def decode_b_target(word, at_addr):
        # Unconditional B: bits[31:26] = 000101, imm26 is a signed word
        # (4-byte unit) offset from this instruction's own address.
        if (word >> 26) != 0b000101:
            return None
        imm26 = word & 0x3FFFFFF
        if imm26 & 0x2000000:  # sign bit of a 26-bit field
            imm26 -= 0x4000000
        return at_addr + imm26 * 4

    def hook(uc, address, size, user_data):
        spins = checked.get(address)
        if spins is None:
            word = struct.unpack("<I", bytes(uc.mem_read(address, 4)))[0]
            if not is_wfe(word):
                checked[address] = False
                return
            next_word = struct.unpack("<I", bytes(uc.mem_read(address + 4, 4)))[0]
            target = decode_b_target(next_word, address + 4)
            spins = checked[address] = (target == address)
        if not spins:
            return
        uc.reg_write(UC_ARM64_REG_PC, address + 8)  # past wfe AND the b-back
        stats["skipped"] += 1
        if verbose:
            print(f"[wfe_skip] skipped self-spinning wfe at {address:#x}")

    uc.hook_add(UC_HOOK_CODE, hook)
    return stats
