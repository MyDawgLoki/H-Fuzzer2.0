"""Load a target binary's memory as Ghidra's headless analyzer sees it --
including its own chained-pointer fixup -- instead of this project's
hand-rolled Mach-O segment parser (unicorn_fuzz.load_target), which never
applies any pointer fixup at all.

Why this exists: this project spent an entire session hand-reverse-
engineering one specific pointer encoding used by the SPTM target binary's
rodata tables (a {uint32_t offset; uint32_t tag} record instead of a
plain 64-bit pointer -- see relofs_fixup.py), confirmed correct for one
68-entry table, then found via Ghidra that the binary actually uses
*kernel-style chained pointer fixups* (a __TEXT,__chain_starts section --
not the userland LC_DYLD_CHAINED_FIXUPS load command, which this
project's manual check for had correctly found absent) covering 1018
pointers throughout the whole binary, not just the one table found by
hand. Ghidra's own fixed-up value for that table matches the hand-
derived formula exactly, confirming both are resolving the same
encoding -- but Ghidra does it completely and for the real mechanism,
rather than reactively and only for addresses a hook happens to catch
faulting.

This does NOT replace sysreg_stub.py, wfe_skip.py, or the harness's own
simulated-RAM setup -- those address genuinely different problems
(instructions Unicorn's CPU model can't execute at all, an unresolvable
multi-core spin-wait, and runtime state normally populated by boot-time
init this harness never runs). It also does NOT fix every crash by
itself: confirmed via direct A/B test that gmmu_tlbi's longest-standing
diagnostic-subsystem crash is IDENTICAL with or without Ghidra's fixed
memory, because that specific bug traces to a value computed at runtime
inside a generic memmove-style utility (a register difference, not a
stored pointer) -- fixing static memory content can't fix a runtime
computation that depends on caller context this harness doesn't fully
replicate.

Usage: first produce the export (see scripts/sptm/export_ghidra_memory.ps1
for the exact headless command), then:

    segments = load_ghidra_memory_export(export_dir)
    flat, bounds = unicorn_fuzz.flatten(segments)
    unicorn_fuzz.map_segments(uc, segments, bounds, flat)
"""
from pathlib import Path


def load_ghidra_memory_export(export_dir):
    """Reads manifest.txt + the per-section .bin files a Ghidra
    ExportFixedMemory-style postScript run produces, and returns a
    `segments` list in the same (vaddr, content, memsz) tuple format
    unicorn_fuzz.flatten()/map_segments() already expect -- so this is a
    drop-in replacement for unicorn_fuzz.load_target()'s return value
    (arch/entry aren't reproduced here; callers that need them should get
    those the usual way and just swap in these segments)."""
    export_dir = Path(export_dir)
    manifest_path = export_dir / "manifest.txt"
    if not manifest_path.is_file():
        raise FileNotFoundError(
            f"no manifest.txt in {export_dir} -- run the Ghidra export first "
            "(see scripts/sptm/export_ghidra_memory.ps1)")

    segments = []
    for line in manifest_path.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        start_hex, size_hex, name = line.split(None, 2)
        start = int(start_hex, 16)
        size = int(size_hex, 16)
        bin_path = export_dir / f"{start_hex}.bin"
        content = bin_path.read_bytes()
        segments.append((start, content, size))
    return segments
