#!/usr/bin/env python3
"""
SPTM Elite Targets — Hunt for bypass + domain escape bugs.

High-value SPTM functions from JBJF analysis:
- Domain table dispatch (permission escalation)
- Hibernation memory mapping (potential kernel bypass)
- MTE tag checks (memory integrity escape)
- GMMU TLBI verification (memory protection bypass)

These are where SPTM bypass bugs hide.

VERIFIED Nov 2026 against the real extracted binary (Parsed Targets/SPTM/
SPTM, from sptm.t8150.release.im4p -- this project never had the actual
binary until this session's firmware extraction, so these "JBJF analysis"
offsets had never been checked against it). The binary is fully stripped
except for `__start` in LC_SYMTAB, so verification worked by reading the
embedded panic/assert strings each function's own adrp/add constants
point at (Apple's firmware embeds __FILE__/__FUNCTION__-style literals
in assert/panic calls even with no symbol table), and for offsets that
didn't match, re-locating the real function by scanning all of
__TEXT_EXEC for code that references the *correct* subsystem's strings,
then walking backward to the nearest real prologue.

Result: 3 of these 5 offsets pointed at a completely unrelated
subsystem's code in this binary. See each entry's "verified" field below.
A 6th target ("MIE region", 0x2d920) also exists in fuzzer_gui.py and
sptm_fuzz_afl.py but was never part of this list -- it was added
separately from an unknown source, and is confirmed wrong (it's actually
validate_t8110dart_dart_id, DART/IOMMU validation) with no replacement
found yet; see sptm_fuzz_afl.py's own notes on it.
"""

# Elite SPTM targets ordered by exploitation potential
SPTM_ELITE_TARGETS = [
    {
        "name": "domain_table_dispatch",
        "offset": 0x4e540,  # corrected from 0x1f8f4 -- see "verified" below
        "risk": "CRITICAL",
        "description": "Domain permission dispatch - can escalate privileges across domains",
        "attack_surface": "Cross-domain access control",
        "exploit_path": "Forge domain table entry -> escape to kernel domain",
        "verified": "0x1f8f4 was actually validate_cputrace_strm_base_id in "
                    "cputrace_validation.c (unrelated assert path). Real "
                    "function at 0x4e540 matches the documented dispatch "
                    "strings (endpoint_id/domain_id/dispatch_entry_addr) "
                    "exactly: bounds-checks X0 as endpoint_id (<15).",
    },
    {
        "name": "hibernation_memory_mapping",
        "offset": 0x1b7ac,
        "risk": "CRITICAL",
        "description": "HIB memory mapping - kernel memory mapping from firmware",
        "attack_surface": "Hibernation image parsing",
        "exploit_path": "Craft malformed HIB image -> kernel memory access",
        "verified": "Correct as-is -- its own string constants resolve to "
                    "real region names (AuxKC-rx, BootKC-rx, TXM-ro/rx/bx).",
    },
    {
        "name": "mte_tag_validation",
        "offset": 0x1a5ac,  # corrected from 0x2b028 -- see "verified" below
        "risk": "HIGH",
        "description": "MTE SK tag page check - memory integrity enforcement",
        "attack_surface": "Tag page validation bypass",
        "exploit_path": "Forge MTE tags -> bypass memory protections",
        "verified": "0x2b028 was actually pio_write_verify_llc_err_inf_nrec "
                    "(PIO/cache-error reporting, unrelated to MTE). Real "
                    "location at 0x1a5ac is sptm_init_mte_boundaries -- but "
                    "that's a one-time boot-init guard (checked via a "
                    "global init-done flag), not a per-request runtime "
                    "check, so it may not be attacker-reachable the way "
                    "this entry's exploit_path assumes. Flagged, not fully "
                    "resolved.",
    },
    {
        # Found Nov 2026 while investigating whether Apple's MIE (Memory
        # Integrity Enforcement, A19/M5) relates to anything in this
        # binary: no literal "MIE"/"EMTE" string exists anywhere in it,
        # but this is almost certainly MIE's underlying implementation --
        # Apple's kernel/SPTM source very plausibly just calls the
        # memory-tagging piece "MTE" (the ARM architectural feature it
        # extends), with "MIE" being the external/marketing name for the
        # full stack built on top of it (type-aware allocators + this +
        # Tag Confidentiality Enforcement).
        #
        # Located via: found the tag-violation enum strings
        # (VIOLATION_ILLEGAL_TAG_FRAME etc.), found the single GLOBAL
        # violation-code-to-name table they live in (232 entries spanning
        # every SPTM subsystem, true base 0x2701e8d8), computed each tag
        # violation's integer table index, then searched the whole binary
        # for code loading those exact integer constants. Found a tight
        # cluster of 3 (VIOLATION_ILLEGAL_TAG_FRAME=0x38 and
        # VIOLATION_ILLEGAL_UNTAG_FRAME=0x39, ~350 bytes apart) --
        # confirmed this is one real function, not mte_tag_validation's
        # boot-init path at 0x1a5ac.
        "name": "mte_tag_runtime_check",
        "offset": 0x5f9d0,
        "risk": "HIGH",
        "description": "Real per-operation MTE/MIE tag validation (tag/untag a physical "
                        "frame), as opposed to mte_tag_validation's one-time boot-init guard. "
                        "Calling convention: X0=physical address (validated against the same "
                        "[lower,upper) physical-range pair gmmu_tlbi uses), X1=tag value "
                        "(bounds-checked, range suggests an extended/enhanced tag width "
                        "beyond plain 4-bit ARM MTE), X2=count/flags, X3=context pointer. "
                        "Manually verified reachable with the existing gmmu_tlbi harness "
                        "infrastructure (simulated physical RAM, sysreg stub, relofs fixup) "
                        "with no changes: executes 9323 real instructions before hitting the "
                        "same shared diagnostic-subsystem issue gmmu_tlbi hits, not a bug of "
                        "its own.",
        "attack_surface": "Tag assignment/validation on attacker-influenced physical frames",
        "exploit_path": "Forge/replay a tag value or frame state the real validation would "
                         "reject -> MTE/MIE bypass (type confusion, UAF detection bypass)",
    },
    {
        "name": "gmmu_tlbi_verification",
        "offset": 0x55890,  # corrected from 0x1c5f8 -- see "verified" below
        "risk": "HIGH",
        "description": "GMMU TLBI completion check - GPU memory protection",
        "attack_surface": "GPU memory access control",
        "exploit_path": "Race condition in TLBI -> stale GPU memory access",
        "verified": "0x1c5f8's content (TLB-maintenance-looking vendor "
                    "sysreg reads) was plausible but never confirmed. Real "
                    "perform_gmmu_tlbi_if_needed (found via its own name "
                    "string + the \"Only CPU pages may need a GMMU TLBI on "
                    "retype\" assert) is at 0x55890: X0 page-aligned + "
                    "range-checked, X1/X2 each bounded <0x44 -- a clean "
                    "match for the existing raw-register calling "
                    "convention, no backing-buffer pointer needed.",
        "decompiled_findings": "Decompiled via Ghidra (Nov 2026) instead of "
                    "hand-tracing raw disassembly further. X1 is NOT an "
                    "arbitrary fuzzable value in the naive sense -- the "
                    "real decompiled logic is "
                    "`if ((uint)current_type != (X1 & 0xff)) goto panic;`, "
                    "i.e. X1 is an ASSERTION of the target page's current "
                    "type, which must match the simulated page-info "
                    "table's actual type (0 / SPTM_UNTYPED for a fresh "
                    "page) for any chance of a non-panicking call. Also "
                    "confirmed (same decompile) that the panic function "
                    "(0xfffffff027104db4, called by every SPTM violation "
                    "path) ends in a genuine, intentional "
                    "`do { WaitForEvent(); } while(true);` -- on real "
                    "hardware a validation failure here halts the device "
                    "forever by design; there is no 'successful return' "
                    "from any path that reaches it, on real silicon or in "
                    "emulation. Getting a clean (non-crashing) AFL dry-run "
                    "seed therefore requires satisfying EVERY precondition "
                    "well enough to avoid panic entirely, not working "
                    "around the panic machinery itself. Found and fixed "
                    "one such precondition (sysreg_stub's landing pad byte "
                    "at +0xb00, representing 'calling_domain', must be "
                    "0x01 to match a real global -- now applied "
                    "unconditionally in sptm_fuzz_afl.py). Found, but did "
                    "not yet locate the exact call site for, a further "
                    "'type class mismatch' panic reached after fixing the "
                    "above two -- it's a shared assertion used from 70+ "
                    "call sites across the binary (confirmed via xref "
                    "scan), so pinpointing the one relevant here needs a "
                    "runtime call-stack trace, not static guessing from "
                    "the xref list (two guesses at the call site were "
                    "wrong). Left as the next concrete step.",
    },
    {
        "name": "pmap_permission_check",
        "offset": 0x1d87c,
        "risk": "HIGH",
        "description": "Physical map permission enforcement",
        "attack_surface": "Page table permission checks",
        "exploit_path": "Type confusion -> bypass pmap permissions",
        "verified": "Correct as-is -- its own string constants resolve to "
                    "real region names (BootKC-rx, SPTM-rx). Note: its real "
                    "'input' is the vbar_el1 system register, not X0-X3 -- "
                    "see scripts/core/sysreg_stub.py's notes on this.",
    },
]

KERNEL_ELITE_TARGETS = [
    {
        "name": "ipc_port_registry",
        "offset": 0x4131594,  # ptrace - starts IPC
        "risk": "CRITICAL",
        "description": "IPC port registry - type confusion vector",
        "attack_surface": "Mach port lifecycle",
        "exploit_path": "UAF in port registry -> arbitrary kernel memory R/W",
    },
    {
        "name": "vm_map_entry_coalesce",
        "offset": 0x40ea370,  # munmap
        "risk": "CRITICAL",
        "description": "VM map coalescing - memory layout control",
        "attack_surface": "Virtual memory management",
        "exploit_path": "Race condition in coalesce -> UAF in kernel memory",
    },
    {
        "name": "iommu_pte_mapping",
        "offset": 0x417aa28,  # recvfrom + IOMMU
        "risk": "HIGH",
        "description": "IOMMU page table entry validation",
        "attack_surface": "DMA memory access",
        "exploit_path": "Forge PTE entry -> DMA to kernel memory",
    },
]

if __name__ == "__main__":
    print("\n" + "="*70)
    print("SPTM ELITE TARGETS - Bounty Hunting Guide")
    print("="*70 + "\n")

    print("🎯 TOP PRIORITY TARGETS:\n")
    for i, target in enumerate(SPTM_ELITE_TARGETS[:3], 1):
        print(f"{i}. {target['name'].upper()}")
        print(f"   Offset: {hex(target['offset'])}")
        print(f"   Risk: {target['risk']}")
        print(f"   Attack: {target['exploit_path']}\n")

    print("\n" + "="*70)
    print("KERNEL ELITE TARGETS (Kernel R/W Path):\n")
    for i, target in enumerate(KERNEL_ELITE_TARGETS[:2], 1):
        print(f"{i}. {target['name'].upper()}")
        print(f"   Offset: {hex(target['offset'])}")
        print(f"   Risk: {target['risk']}")
        print(f"   Attack: {target['exploit_path']}\n")

    print("="*70)
    print("BOUNTY STRATEGY:")
    print("="*70)
    print("""
1. FUZZ SPTM domain_table_dispatch (0x1f8f4)
   → Look for crashes/hangs in permission checks
   → Crashes = potential privilege escalation

2. FUZZ hibernation_memory_mapping (0x1b7ac)
   → Malformed HIB inputs could bypass memory checks
   → Success = kernel memory access

3. ESCALATE via IPC port registry (kernel 0x4131594)
   → Chain SPTM bypass with kernel UAF
   → Result = arbitrary kernel R/W

4. REPORT to Apple security team
   → "Found using Claude AI fuzzing infrastructure"
   → $$$ Big bounty
    """)
