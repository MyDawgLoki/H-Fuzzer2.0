#!/usr/bin/env python3
"""unicornafl harness for iOS SPTM (Secure Processor Task Manager) fuzzing.

Targets SPTM functions via ARM64e emulation.
SPTM is the secure processor firmware handling hibernation, paging, and domains.

Run under AFL++ as:
    afl-fuzz -U -m none -i <seeds> -o <out> -V <seconds> -- \
        python3 sptm_fuzz_afl.py <path to sptm binary> @@
"""
import struct
from struct import unpack
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "core"))
import unicorn_fuzz as uf
import shared_cache as sc
import pac_strip as ps
import sysreg_stub as ss
import relofs_fixup as rf
import ghidra_memory_loader as gm

from unicornafl import Uc, UC_ARCH_ARM64, UC_MODE_ARM, uc_afl_fuzz
from unicorn.arm64_const import (UC_ARM64_REG_LR, UC_ARM64_REG_PC,
                                  UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X1,
                                  UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X8,
                                  UC_CPU_ARM64_MAX)

# Sentinel
SENTINEL_LR = 0xDEAD0000

# Memory layout
SCRATCH_BASE = 0x70000000
INPUT_ADDR = SCRATCH_BASE
TEMP_ADDR = SCRATCH_BASE + 0x1000
STACK_ADDR = SCRATCH_BASE + 0x10000
# 2MB, not the 64KB this started as. Confirmed necessary: when a target
# function's own input-validation fails (which it reliably will on cold
# fuzzer input with no prior state), it takes a rich diagnostic panic/log
# path (nested helper calls building up a multi-field debug message) that
# alone uses a ~2.8KB local buffer on top of several stacked call frames.
# With a 64KB stack, SP walked below the mapped stack region entirely
# before that path finished, which looked identical to a real crash
# (UC_ERR_FETCH_UNMAPPED) until traced with RUST_LOG=trace + manual SP
# inspection. 2MB is comfortably past what was observed needed (~0x209xxx
# of total SP travel in one observed trace).
STACK_SIZE = 0x200000
# A dedicated, mapped "safe landing pad" that stubbed system-register reads
# point at (see sysreg_stub below), instead of the default stub_value=0.
# Real SPTM code very plausibly uses a system register as a base pointer
# for a domain/dispatch table and then branches through it -- with a
# zeroed base that branches straight into unmapped memory and faults with
# UC_ERR_FETCH_UNMAPPED on literally the first fuzzing run, independent of
# the input bytes (confirmed: this happened on every default seed with
# RUST_LOG=trace showing "Child returns: Invalid memory fetch" at the same
# address every time). Filling this page with RET instructions means a
# stray branch into it returns immediately instead of faulting.
SYSREG_LANDING_PAD = STACK_ADDR + STACK_SIZE
# 64KB, not the 4KB this started as. Confirmed necessary: real code treats
# a stubbed vendor register (s3_6_c15_c11_1, used as a "current CPU/domain
# execution context" pointer) as a pointer into a real struct and reads
# fields from it at offsets well past one page (e.g. a call-count counter
# at +0x17c0) -- a too-small landing pad meant those reads walked off the
# mapped page into genuinely unmapped memory and faulted.
SYSREG_LANDING_PAD_SIZE = 0x10000
RET_INSN = bytes.fromhex("c0035fd6")  # `ret`


def main():
    if len(sys.argv) < 3:
        print("usage: sptm_fuzz_afl.py <path to sptm binary> <input file>")
        return 1
    sptm_path, input_file = sys.argv[1], sys.argv[2]

    # Prefer Ghidra's own fully-analyzed, chained-pointer-fixed-up memory
    # image over this project's hand-rolled Mach-O segment parser, if an
    # export is present (scripts/sptm/export_ghidra_memory.ps1). Confirmed
    # Nov 2026: this binary uses kernel-style chained pointer fixups (a
    # __TEXT,__chain_starts section) covering 1018 pointers that
    # unicorn_fuzz.load_target() never resolves at all -- Ghidra's fixed
    # value for one such table (independently reverse-engineered by hand
    # over a full session; see relofs_fixup.py) matched exactly. Falls
    # back to the hand-rolled parser if no export exists yet, so this
    # harness still works standalone without a Ghidra install.
    ghidra_export_dir = Path(sptm_path).resolve().parent / "ghidra_memory_export"
    if ghidra_export_dir.is_dir():
        segments = gm.load_ghidra_memory_export(ghidra_export_dir)
        arch = "arm64"
        print(f"Using Ghidra-fixed memory export: {ghidra_export_dir}", file=sys.stderr)
    else:
        arch, entry, segments = uf.load_target(sptm_path)
        if arch != "arm64":
            print(f"ERROR: expected arm64, got {arch}")
            return 1
    flat_image, bounds = uf.flatten(segments)

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.ctl_set_cpu_model(UC_CPU_ARM64_MAX)
    uf.map_segments(uc, segments, bounds, flat_image)
    uc.mem_map(SCRATCH_BASE, STACK_ADDR + STACK_SIZE - SCRATCH_BASE)
    uc.mem_map(SYSREG_LANDING_PAD, SYSREG_LANDING_PAD_SIZE)
    # A `ret` at the exact stubbed address (safe if the code branches to it
    # as a function pointer) immediately followed by zero bytes (safe if
    # the code instead treats it as a data/string pointer -- a strlen-style
    # scan finds a null terminator within the first few bytes and never
    # walks off this page). Confirmed necessary: the real SPTM binary calls
    # a generic NEON strlen-style routine on a value derived from a stubbed
    # register, and an all-RET-bytes page (no zero byte anywhere) made that
    # scan walk straight off the end of the page and fault anyway.
    uc.mem_write(SYSREG_LANDING_PAD, RET_INSN + b"\x00" * (SYSREG_LANDING_PAD_SIZE - len(RET_INSN)))
    # Real SPTM code treats the stubbed per-CPU context struct's byte at
    # +0xb00 as the current "calling_domain" and compares it against a
    # real global (DAT_fffffff02709e240's first byte). Confirmed via
    # Ghidra decompile + direct memory read: that real byte is 0x01 in
    # this target binary. Zero (this page's default) doesn't match,
    # unconditionally triggering gmmu_tlbi's panic path whenever its X1
    # argument's low byte is nonzero. Matching it here is required for any
    # chance at a non-panicking call with X1 != 0.
    uc.mem_write(SYSREG_LANDING_PAD + 0xb00, b"\x01")

    # gmmu_tlbi (0x55890) validates its address argument against a stored
    # [lower, upper) physical-memory-range pair at 0xfffffff02709e208/+0x210
    # (confirmed via disassembly: `and x11,x20,#0x3fff; cmp x11,#0;
    # ccmp x20,x9,#0,eq; ccmp x20,x10,#2,hs; b.hs error_path` -- a page-
    # aligned-and-in-range check), then indexes a per-physical-page info
    # table (16 bytes/entry, 16KB pages) via a base pointer stored at
    # 0xfffffff02709d538: `lsr x8,x9,#0xe; ldr x9,[...+0x538];
    # add x19,x9,w8,uxtw#4`. Both fields are normally populated by SPTM's
    # own boot-time init (__start), which this harness never runs -- raw
    # file bytes confirmed zero at both locations. Left as-is (zero bounds,
    # null table pointer), EVERY input fails the range check immediately
    # and falls into a rich diagnostic panic path whose string-formatting
    # code crashes on a separate, unrelated uninitialized-table bug (see
    # sptm_elite_targets.py's gmmu_tlbi entry) -- that panic-formatter bug
    # recurs on other failure paths too and is not resolved here.
    #
    # Simulating a small, bounded "physical RAM" region (instead of a
    # maximally-permissive range) with a correspondingly-sized backing
    # page-info table lets X0 values within it reach real logic instead of
    # the error path. Confirmed via manual trace: took execution from an
    # immediate crash (within ~30 instructions) to 2694 real instructions
    # executed before hitting the separate panic-formatter bug. This is a
    # deliberate placeholder (16MB, 16KB pages), not a real device's actual
    # DRAM layout -- any finding gated on real physical-memory contents
    # needs independent confirmation, same caveat as sysreg_stub.py's stub
    # values.
    GMMU_PHYS_BASE = 0x80000000
    GMMU_PHYS_SIZE = 0x1000000  # 16MB
    GMMU_PAGE_SIZE = 0x4000     # 16KB, matches the >> 0xe (14-bit) shift above
    GMMU_PAGE_INFO_ENTRY_SIZE = 16
    gmmu_num_pages = GMMU_PHYS_SIZE // GMMU_PAGE_SIZE
    gmmu_page_info_table = SYSREG_LANDING_PAD + SYSREG_LANDING_PAD_SIZE
    gmmu_page_info_table_size = (gmmu_num_pages * GMMU_PAGE_INFO_ENTRY_SIZE + 0xFFF) & ~0xFFF
    uc.mem_map(GMMU_PHYS_BASE, GMMU_PHYS_SIZE)
    uc.mem_map(gmmu_page_info_table, gmmu_page_info_table_size)
    uc.mem_write(0xfffffff02709e208, GMMU_PHYS_BASE.to_bytes(8, "little"))
    uc.mem_write(0xfffffff02709e210, (GMMU_PHYS_BASE + GMMU_PHYS_SIZE).to_bytes(8, "little"))
    uc.mem_write(0xfffffff02709d538, gmmu_page_info_table.to_bytes(8, "little"))

    # Unconditional: real SPTM code reads/writes system registers within
    # its first ~20 instructions (both Apple vendor-space ones like APRR/
    # GXF, and standard-but-wrong-exception-level ones like TPIDR_EL2 --
    # this harness has no real EL2/privileged context set up at all), and
    # either kind traps with UC_ERR_EXCEPTION on Unicorn's generic ARM64
    # model. Verified against the real extracted binary (Nov 2026): without
    # this, execution dies within ~20-25 instructions of any of the 6
    # documented target offsets; with it, a full 20000-instruction trace
    # completes cleanly. Unlike the shared-cache mapper below (userspace-
    # framework-only), SPTM needs this regardless of whether a shared
    # cache is even present.
    sysreg_stats = ss.install_sysreg_stub_hook(uc, verbose=False, stub_value=SYSREG_LANDING_PAD)

    # Unconditional, like the sysreg stub above. This binary's rodata
    # tables encode string references as {uint32_t offset-from-__TEXT-
    # area-base; uint32_t tag} instead of plain 64-bit absolute pointers
    # (confirmed Nov 2026: scanned the whole binary for this exact tag
    # pattern -- 487 of 499 matches decode to a clean, sensible string;
    # the other 12 are coincidental bit-pattern matches unrelated to this
    # encoding, not failures of the formula). A plain 64-bit load picks up
    # both halves as one number that looks like garbage (e.g.
    # 0x001000000000b9ec) until decoded. Whatever caller-side code is
    # normally responsible for recognizing and decoding this tag isn't
    # executed here (we jump directly into a target function), so this
    # raw, undecoded value reaches whichever generic helper consumes it --
    # confirmed to be more than one (a strlen-style routine AND,
    # separately, a memcpy-style routine both dereference it directly) --
    # and faults. Lazily maps real content at any tagged address that
    # faults, so whichever helper touches it (and whatever shares that
    # page) just works, regardless of which function or how many there
    # turn out to be.
    relofs_stats = rf.install_relofs_fixup_hook(uc, flat_image, bounds, verbose=False)

    # Install shared cache lazy mapper and PAC-strip hook
    # NOTE: matches the "Parsed Targets/<Target>/<file>" convention used by
    # CoreGraphics/ImageIO (3 parents to reach the Decomp root's
    # dyld_shared_cache/) -- adjust if the eventual extracted SPTM binary
    # ends up one level shallower than that.
    cache_main = Path(sptm_path).resolve().parent.parent.parent / "dyld_shared_cache" / "dyld_shared_cache_arm64e"
    if cache_main.is_file():
        try:
            index = sc.build_region_index(cache_main)
            sc.install_lazy_mapper(uc, index, verbose=False)
        except Exception as e:
            print(f"WARNING: failed to install lazy mapper: {e}", file=sys.stderr)
        try:
            ps.install_pac_strip_hook(uc, verbose=False)
        except Exception as e:
            print(f"WARNING: failed to install PAC-strip hook: {e}", file=sys.stderr)

    # Find __TEXT_EXEC segment.
    # SPTM: __TEXT_EXEC is documented (and verified against the real
    # extracted binary, Parsed Targets/SPTM/SPTM, Nov 2026) at
    # 0xfffffff0270a4000 -- NOT the highest-addressed kernel/secure-space
    # segment. All 8 of this binary's segments share the 0xfffffff0...
    # prefix, and the actual highest one (0xfffffff027138000, filesize
    # 0x20 bytes) is a tail padding/metadata segment, not code. The
    # previous "pick the max vaddr above the threshold" heuristic silently
    # picked that tail segment instead, which would have computed every
    # one of the 6 bug offsets below into garbage/non-code memory.
    KNOWN_TEXT_EXEC_VADDR = 0xFFFFFFF0270A4000
    text_exec_vaddr = None
    for vaddr, _, _ in segments:
        if vaddr == KNOWN_TEXT_EXEC_VADDR:
            text_exec_vaddr = vaddr
            break
    if text_exec_vaddr is None:
        print(f"WARNING: documented __TEXT_EXEC vaddr {KNOWN_TEXT_EXEC_VADDR:#x} not "
              "found in this binary's segments -- falling back to the 'highest "
              "kernel-space vaddr' heuristic, which is known to be wrong for the "
              "verified binary and may point at a non-code segment. Re-verify the "
              "offset for whatever binary this actually is.", file=sys.stderr)
        for vaddr, _, _ in segments:
            if vaddr > 0xFFFFFC0000000000:  # Kernel/secure space
                if text_exec_vaddr is None or vaddr > text_exec_vaddr:
                    text_exec_vaddr = vaddr

    if text_exec_vaddr is None:
        print("ERROR: could not find __TEXT_EXEC segment")
        return 1

    # SPTM ELITE TARGETS - corrected offsets, verified against the real
    # extracted binary (Nov 2026).
    #
    # The original offsets (still in sptm_elite_targets.py's docstring:
    # "High-value SPTM functions from JBJF analysis") were a third-party
    # analysis of SOME SPTM build, never checked against this project's
    # own extracted binary -- which didn't exist locally until this
    # session's firmware extraction. Verified each one the only way
    # possible on a stripped binary (only __start survives in LC_SYMTAB):
    # read the embedded panic/assert strings each function's own adrp/add
    # constants point at, which routinely embed __FILE__/__FUNCTION__-
    # style literals. 3 of the 5 original offsets landed in a completely
    # unrelated subsystem's code (confirmed by reading those strings);
    # for those, re-located the real function by scanning all of
    # __TEXT_EXEC for instructions that reference the *correct* subsystem's
    # strings (e.g. "perform_gmmu_tlbi_if_needed", the dispatch_cmd_handler
    # trace strings), then walking backward to the nearest real prologue
    # (`sub sp, sp, #imm` / `pacibsp` / `stp ..., [sp, #-imm]!`).
    #
    # - 0x1f8f4 -> 0x4e540  domain dispatch: WRONG at 0x1f8f4 (that's
    #   actually validate_cputrace_strm_base_id in cputrace_validation.c,
    #   an unrelated assert path). Real function at 0x4e540 matches the
    #   documented "SPTM Dispatch"/endpoint_id/domain_id/dispatch_entry_addr
    #   strings exactly: reads a per-CPU vendor sysreg as the caller-domain
    #   context, bounds-checks X0 as endpoint_id (<15) against a per-domain
    #   dispatch table (domain*480-byte stride).
    # - 0x1b7ac  hibernation mapping: offset itself looks correct -- its
    #   own adrp/add constants resolve to real region-name strings
    #   (AuxKC-rx, BootKC-rx, TXM-ro/rx/bx, BootKC-rs/bx), matching
    #   "hibernation memory mapping" semantics. Left unchanged.
    # - 0x2b028 -> 0x1a5ac  mte check: WRONG at 0x2b028 (that's actually
    #   pio_write_verify_llc_err_inf_nrec, a PIO/cache-error reporting
    #   path, unrelated to MTE). Real function at 0x1a5ac is
    #   sptm_init_mte_boundaries -- BUT this sets MTE-related vendor
    #   sysregs as a one-time boot-init guard (checked via a global
    #   init-done flag), not a per-request runtime check. It's the
    #   correct *location* for the MTE_TAG_STORAGE/TagOffset_EL2 strings,
    #   but likely not attacker-reachable the way a per-syscall validation
    #   function would be -- flagged here, not fully resolved.
    # - 0x2d920  "MIE region": not even in sptm_elite_targets.py's own
    #   5-entry JBJF list (that list has exactly the other 5 of these 6
    #   targets) -- this one was added from an unknown/unverified source
    #   separately. Confirmed WRONG at 0x2d920 (that's
    #   validate_t8110dart_dart_id, DART/IOMMU instance validation, in
    #   t8110dart_validation.h). No string match found anywhere in the
    #   binary for "mie"/"integrity"/"enforce"/"aprr" that would identify
    #   a real replacement -- left unresolved. Treat this target as
    #   unverified/likely invalid until a real location is found, or drop
    #   it in favor of the DART validation function it actually points at
    #   (a legitimately interesting target in its own right, just
    #   mislabeled).
    # - 0x1c5f8 -> 0x55890  gmmu tlbi: the original offset's content
    #   (TLB-maintenance-looking vendor sysreg reads) was plausible-
    #   looking but never confirmed; the real perform_gmmu_tlbi_if_needed
    #   (found via its own name string + the "Only CPU pages may need a
    #   GMMU TLBI on retype" assert) is at 0x55890 instead, and its
    #   calling convention is a strong, clean match: X0 is page-aligned
    #   and range-checked against two stored bounds (a real address
    #   argument), X1/X2 are each bounded <0x44 (68) -- small enum-like
    #   scalars, which our existing raw-register calling convention
    #   already matches without needing a backing-buffer pointer fix.
    # - 0x1d87c  pmap permissions: offset itself looks correct -- its own
    #   adrp/add constants resolve to real region-name strings
    #   (BootKC-rx, SPTM-rx), matching "pmap permission check" semantics.
    #   Left unchanged. (Separately: its real "input" is vbar_el1, a
    #   system register, not X0-X3 -- see sysreg_stub.py's note on this.)

    sptm_offsets = [
        0x4e540,     # PRIMARY: Domain dispatch (corrected from 0x1f8f4)
        0x1b7ac,     # Hibernation mapping (verified correct as-is)
        0x1a5ac,     # MTE init-boundaries (corrected from 0x2b028; boot-init, not per-request)
        0x2d920,     # UNVERIFIED "MIE region" -- actually validate_t8110dart_dart_id
        0x55890,     # GMMU TLBI (corrected from 0x1c5f8; cleanly fuzzable as-is)
        0x1d87c,     # Pmap permissions (verified correct as-is; real input is vbar_el1)
        0x5f9d0,     # Real MTE/MIE runtime tag check (NOT mte_tag_validation's boot-init
                      # path) -- see sptm_elite_targets.py's mte_tag_runtime_check entry
    ]

    # Use first offset
    target_offset = sptm_offsets[0]
    target_handler = text_exec_vaddr + target_offset

    if len(sys.argv) > 3:
        # Allow overriding offset: sptm_fuzz_afl.py <path> <input> <offset>
        try:
            target_offset = int(sys.argv[3], 16)
            target_handler = text_exec_vaddr + target_offset
        except ValueError:
            pass

    # Snapshot the clean CPU state (all registers) right after setup,
    # before any round has run. Restoring this each round clears whatever
    # the previous round's execution left in registers this callback
    # doesn't explicitly overwrite (X4-X7, X9-X30, flags, ...), on top of
    # the memory reset above.
    pristine_ctx = uc.context_save()

    def place_input_callback(uc, input_bytes, persistent_round, data):
        uc.context_restore(pristine_ctx)
        # AFL's calibration/persistent loop re-executes the SAME mapped Uc
        # instance multiple times per seed (calibration alone re-runs a
        # seed up to 7x) without ever re-exec'ing the process. Real SPTM
        # code mutates its own data segments (domain-table state, locks,
        # flags) on round 1; without resetting memory back to its pristine
        # just-loaded bytes before round 2+, the function takes whatever
        # path that now-stale-but-not-reset state leads to, which isn't
        # the same path a cold call would take and can crash where a real
        # (stateless, freshly-loaded) call wouldn't. This is why a single
        # manual invocation (always exactly one round) ran clean while
        # every real afl-fuzz dry run crashed on the very same seed bytes.
        # Rewrite every segment's original bytes back into place each
        # round so every round starts from the same pristine state.
        for vaddr, start, length in bounds:
            if length:
                uc.mem_write(vaddr, flat_image[start:start + length])

        # Convert to bytes if needed (unicornafl may pass ctypes array)
        input_bytes = bytes(input_bytes)
        if len(input_bytes) > 4096:
            return False

        # SPTM functions typically expect 4-6 arguments in X0-X7
        # Same 4-register wrapper pattern as CoreGraphics/ImageIO/KernelCache
        input_padded = input_bytes.ljust(32, b'\x00')

        # Extract 4 64-bit values from input
        x0 = unpack("<Q", input_padded[0:8])[0]
        x1 = unpack("<Q", input_padded[8:16])[0]
        x2 = unpack("<Q", input_padded[16:24])[0]
        x3 = unpack("<Q", input_padded[24:32])[0]

        # Set ARM64 argument registers
        uc.reg_write(UC_ARM64_REG_X0, x0)
        uc.reg_write(UC_ARM64_REG_X1, x1)
        uc.reg_write(UC_ARM64_REG_X2, x2)
        uc.reg_write(UC_ARM64_REG_X3, x3)

        # For SPTM, X8 may be used for extended arguments or operation selectors
        if len(input_bytes) >= 33:
            x8 = input_bytes[32]
        else:
            x8 = 0
        uc.reg_write(UC_ARM64_REG_X8, x8)

        # Set up stack and jump to target function
        uc.reg_write(UC_ARM64_REG_SP, STACK_ADDR + STACK_SIZE - 0x100)
        uc.reg_write(UC_ARM64_REG_LR, SENTINEL_LR)
        uc.reg_write(UC_ARM64_REG_PC, target_handler)
        return True

    uc_afl_fuzz(
        uc=uc,
        input_file=input_file,
        place_input_callback=place_input_callback,
        exits=[SENTINEL_LR],
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
