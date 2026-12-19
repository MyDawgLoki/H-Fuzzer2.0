"""Relative-offset string-reference fixup for Unicorn (Apple secure-firmware
rodata tables).

Several of this firmware's lookup tables (confirmed: a 68-entry SPTM page-
type name table in scripts/sptm's target binary) store string references
as an 8-byte record that is NOT a plain 64-bit absolute pointer:

    uint32_t offset;     // relative to a fixed low __TEXT-area segment base
    uint32_t tag;        // a fixed marker value for this encoding, e.g. 0x00100000

A plain 64-bit `ldr x8, [table + idx*8]` loads both halves as one number
(e.g. 0x001000000000b9ec), which looks exactly like address-shaped garbage
when printed, but is not garbage at all -- decoding it as
`base + (raw & 0xFFFFFFFF)` and reading a C string from there gives a
clean, sensible name every time (verified against all 68 entries of one
such table: SPTM_UNTYPED, SPTM_RO, XNU_PAGE_TABLE, TXM_DEFAULT, ...).

This harness doesn't execute whatever caller-side code is normally
responsible for recognizing and decoding this tag before using the value
as a pointer (we jump directly into a target function, skipping its real
callers' context) -- so the raw, undecoded value reaches whatever generic
helper consumes it (a strlen-style routine, a memcpy-style routine, ...)
as-is and faults.

Originally this was handled with a UC_HOOK_CODE hook at known entry
points of one specific helper -- but the SAME tagged value reaches
*multiple, different* shared helpers (confirmed: a strlen-style routine
AND, separately, a memcpy-style routine both dereference it directly),
so hooking individual entry points is a losing, whack-a-mole game against
however many consumers exist. install_relofs_fixup_hook() instead hooks
Unicorn's own UC_HOOK_MEM_READ_UNMAPPED/UC_HOOK_MEM_FETCH_UNMAPPED: *any*
faulting access whose address carries this specific tag in its upper 32
bits gets a fresh page lazily mapped there, backed by a COPY of the
correctly-decoded location's real bytes -- so whichever helper touches it
next (and the one after that, and so on for the rest of that region)
just works, regardless of which function it is or how it got the address.
"""
import struct

RELOFS_TAG = 0x00100000
RELOFS_BASE = 0xFFFFFFF027004000
PAGE = 0x1000


def install_relofs_fixup_hook(uc, flat_image, bounds, verbose=False):
    """Installs the lazy-mapping hook. `flat_image`/`bounds` are the same
    values unicorn_fuzz.flatten() already produced for the main segment
    load, reused here to read the real bytes at a decoded address without
    a second file open. Returns a stats dict with a running 'mapped'
    count (pages) and 'decoded' count (distinct tagged addresses seen)."""
    from unicorn import UC_HOOK_MEM_FETCH_UNMAPPED, UC_HOOK_MEM_READ_UNMAPPED

    stats = {"mapped": 0, "decoded": 0}
    mapped_pages = set()

    def read_real_bytes(vaddr, n):
        for v, start, length in bounds:
            if v <= vaddr < v + length:
                off = vaddr - v
                return flat_image[start + off: start + off + n]
        return None

    def hook(uc, access, address, size, value, user_data):
        if (address >> 32) != RELOFS_TAG:
            return False  # not our tag -- let Unicorn report the real fault
        real_addr = RELOFS_BASE + (address & 0xFFFFFFFF)

        page_base = address & ~(PAGE - 1)
        if page_base in mapped_pages:
            return True  # already mapped, just a different offset in it
        real_page_base = RELOFS_BASE + (page_base & 0xFFFFFFFF)
        real_bytes = read_real_bytes(real_page_base, PAGE)
        if real_bytes is None:
            return False  # decoded address isn't in the real image either

        uc.mem_map(page_base, PAGE)
        uc.mem_write(page_base, bytes(real_bytes).ljust(PAGE, b"\x00"))
        mapped_pages.add(page_base)
        stats["mapped"] += 1
        stats["decoded"] += 1
        if verbose:
            print(f"[relofs_fixup] mapped tagged page {page_base:#x} "
                  f"<- real {real_page_base:#x} (first access {address:#x} -> {real_addr:#x})")
        return True

    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED, hook)
    return stats
