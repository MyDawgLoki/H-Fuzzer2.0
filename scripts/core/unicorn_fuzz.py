"""Unicorn-Engine fuzzer for Fuzzer 2.0.

Loads the target (an ELF/PE binary, or a flat/raw image) into a Unicorn CPU
emulator and repeatedly re-runs it from its entry point on a mutated copy
of the image, looking for crashes (invalid memory access, invalid
instruction, etc.). Unique crash-triggering inputs are saved under
./crashes/<target name>/ next to this script for later triage.

Supports x86 / x86_64 and ARM / ARM64. ELF and PE headers are parsed with
the stdlib `struct` module (machine type, entry point, loadable segments);
anything else is treated as a flat image loaded at FUZZ_BASE_ADDR.

Env overrides (all optional):
    FUZZ_ARCH           x86 | x64 | arm | arm64   (skips auto-detection)
    FUZZ_BASE_ADDR      load address for a flat/raw image (default 0x100000)
    FUZZ_ITERATIONS     number of fuzz iterations (default 2000)
    FUZZ_MAX_INSNS      max instructions emulated per iteration (default 20000)
    FUZZ_TIME_BUDGET_S  wall-clock budget in seconds; stops early past this (default 60)
    FUZZ_MUTATE_RATE    fraction of image bytes mutated per iteration (default 0.01)
    FUZZ_SEED           RNG seed, for a reproducible run

Exit code: 0 unless the target could not be loaded/emulated at all (bad
file, unsupported architecture, Unicorn missing) -- finding crashes is the
point of this script, not a failure of it.
"""
import json
import os
import random
import struct
import sys
import time
from datetime import datetime
from pathlib import Path

try:
    from unicorn import (Uc, UC_ARCH_ARM, UC_ARCH_ARM64, UC_ARCH_X86, UC_ERR_OK,
                          UC_HOOK_MEM_INVALID, UC_MODE_32, UC_MODE_64, UC_MODE_ARM,
                          UC_MODE_THUMB, UcError)
    from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_SP
    from unicorn.arm64_const import UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_CPU_ARM64_MAX
    from unicorn.x86_const import UC_X86_REG_EIP, UC_X86_REG_ESP, UC_X86_REG_RIP, UC_X86_REG_RSP
except ImportError:
    print("ERROR: the 'unicorn' package is not installed. Run: pip install unicorn")
    sys.exit(1)

PAGE = 0x1000
STACK_SIZE = 1 * 1024 * 1024


def align_down(x, a=PAGE):
    return x & ~(a - 1)


def align_up(x, a=PAGE):
    return (x + a - 1) & ~(a - 1)


# ---------- format sniffing ----------

def parse_elf(data):
    if data[:4] != b"\x7fELF":
        return None
    is64 = data[4] == 2
    le = data[5] == 1
    end = "<" if le else ">"
    if is64:
        e_machine, = struct.unpack_from(end + "H", data, 0x12)
        e_entry, = struct.unpack_from(end + "Q", data, 0x18)
        e_phoff, = struct.unpack_from(end + "Q", data, 0x20)
        e_phentsize, e_phnum = struct.unpack_from(end + "HH", data, 0x36)
    else:
        e_machine, = struct.unpack_from(end + "H", data, 0x12)
        e_entry, = struct.unpack_from(end + "I", data, 0x18)
        e_phoff, = struct.unpack_from(end + "I", data, 0x1C)
        e_phentsize, e_phnum = struct.unpack_from(end + "HH", data, 0x2A)

    EM_ARCH = {3: "x86", 62: "x64", 40: "arm", 183: "arm64"}
    arch = EM_ARCH.get(e_machine)
    if arch is None:
        return None

    segments = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if is64:
            p_type, p_flags, p_offset, p_vaddr, _, p_filesz, p_memsz = struct.unpack_from(
                end + "IIQQQQQ", data, off)
        else:
            p_type, p_offset, p_vaddr, _, p_filesz, p_memsz, p_flags = struct.unpack_from(
                end + "IIIIIII", data, off)
        if p_type != 1:  # PT_LOAD
            continue
        segments.append((p_vaddr, data[p_offset:p_offset + p_filesz], p_memsz))

    return {"arch": arch, "entry": e_entry, "segments": segments}


def parse_pe(data):
    if data[:2] != b"MZ":
        return None
    e_lfanew, = struct.unpack_from("<I", data, 0x3C)
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return None
    fh = e_lfanew + 4
    machine, num_sections = struct.unpack_from("<HH", data, fh)
    size_opt, = struct.unpack_from("<H", data, fh + 16)
    oh = fh + 20

    IMAGE_ARCH = {0x14C: "x86", 0x8664: "x64", 0x1C0: "arm", 0x1C4: "arm", 0xAA64: "arm64"}
    arch = IMAGE_ARCH.get(machine)
    if arch is None or size_opt == 0:
        return None

    magic, = struct.unpack_from("<H", data, oh)
    entry_rva, = struct.unpack_from("<I", data, oh + 16)
    if magic == 0x20B:  # PE32+
        image_base, = struct.unpack_from("<Q", data, oh + 24)
    else:  # PE32
        image_base, = struct.unpack_from("<I", data, oh + 28)

    sh = oh + size_opt
    segments = []
    for i in range(num_sections):
        off = sh + i * 40
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, off + 8)
        segments.append((image_base + vaddr, data[rawptr:rawptr + rawsize], max(vsize, rawsize)))

    return {"arch": arch, "entry": image_base + entry_rva, "segments": segments}


MH_MAGIC_64 = 0xFEEDFACF
MH_MAGIC = 0xFEEDFACE
MH_FILESET = 0xC
LC_SEGMENT = 0x1
LC_SEGMENT_64 = 0x19
LC_UNIXTHREAD = 0x5
LC_FILESET_ENTRY = 0x35
CPU_TYPE_ARCH = {0x0100000C: "arm64", 0x0000000C: "arm"}


def parse_macho(data, base=0):
    """Parse a Mach-O header at `base` within `data`. For an MH_FILESET
    kernel collection (iOS 13+ kernelcache), `filesets` maps each bundled
    image's name (e.g. "com.apple.kernel") to its offset in `data` so the
    caller can recurse into the one it actually wants to emulate."""
    if len(data) < base + 32:
        return None
    magic, = struct.unpack_from("<I", data, base)
    if magic == MH_MAGIC_64:
        is64 = True
    elif magic == MH_MAGIC:
        is64 = False
    else:
        return None

    if is64:
        _, cputype, _subtype, filetype, ncmds, _sizeofcmds, _flags, _reserved = \
            struct.unpack_from("<IiIIIIII", data, base)
        hdr_size = 32
    else:
        _, cputype, _subtype, filetype, ncmds, _sizeofcmds, _flags = \
            struct.unpack_from("<IiIIIII", data, base)
        hdr_size = 28

    arch = CPU_TYPE_ARCH.get(cputype)
    if arch is None:
        # Recognised Mach-O container, but not a CPU type Unicorn can emulate.
        # Several Apple coprocessors (AVE, ISP, ANE, SIO, ...) ship firmware in
        # a Mach-O-shaped container with a vendor-specific cputype that isn't a
        # real ISA -- don't silently fall back to treating this as a flat x86/
        # ARM image, that would "emulate" garbage and report bogus crashes.
        return {"arch": None, "entry": None, "segments": [], "filetype": None,
                "filesets": {}, "cputype": cputype}

    segments, filesets, entry = [], {}, None
    off = base + hdr_size
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if is64 and cmd == LC_SEGMENT_64:
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, off + 24)
            content = data[base + fileoff:base + fileoff + filesize] if filesize else b""
            segments.append((vmaddr, content, vmsize))
        elif not is64 and cmd == LC_SEGMENT:
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<IIII", data, off + 24)
            content = data[base + fileoff:base + fileoff + filesize] if filesize else b""
            segments.append((vmaddr, content, vmsize))
        elif cmd == LC_UNIXTHREAD:
            state_off = off + 16  # cmd, cmdsize, flavor, count
            entry = (struct.unpack_from("<Q", data, state_off + 256)[0] if is64
                      else struct.unpack_from("<I", data, state_off + 60)[0])
        elif cmd == LC_FILESET_ENTRY:
            vmaddr, fileoff, str_off, _reserved = struct.unpack_from("<QQII", data, off + 8)
            name_end = data.index(b"\x00", off + str_off)
            filesets[data[off + str_off:name_end].decode("ascii", "replace")] = base + fileoff
        off += cmdsize

    return {"arch": arch, "entry": entry, "segments": segments, "filetype": filetype,
            "filesets": filesets}


MAX_IMAGE_SPAN = int(os.environ.get("FUZZ_MAX_IMAGE_SPAN", str(256 * 1024 * 1024)))


def load_target(path):
    """Returns (arch, entry, segments) where segments is a list of
    (vaddr, content_bytes, memsz) tuples, each mapped independently --
    dylibs extracted from the dyld shared cache keep their original
    shared-cache addresses, so __TEXT and __LINKEDIT can be gigabytes
    apart even though each individual segment is tiny."""
    data = Path(path).read_bytes()
    arch_override = os.environ.get("FUZZ_ARCH")

    parsed = parse_elf(data) or parse_pe(data) or parse_macho(data)
    if parsed and parsed["arch"] is None:
        raise ValueError(
            f"recognised a Mach-O header but cputype {parsed['cputype']:#x} is not a "
            "standard CPU architecture -- this is likely a proprietary Apple coprocessor "
            "firmware blob (AVE/ISP/ANE/SIO/...) in a Mach-O-shaped container, which "
            "Unicorn cannot emulate. Not treating it as a flat image (that would just "
            "emulate garbage).")
    if parsed and parsed.get("filetype") == MH_FILESET:
        # Kernel collection: recurse into the bundled image the caller wants
        # (default: the kernel itself, not a kext) to get its real segments/entry.
        want = os.environ.get("FUZZ_MACHO_ENTRY", "com.apple.kernel")
        filesets = parsed["filesets"]
        target_off = filesets.get(want)
        if target_off is None and filesets:
            print(f"WARNING: '{want}' not found in fileset "
                  f"({len(filesets)} entries); using first entry instead")
            target_off = next(iter(filesets.values()))
        nested = parse_macho(data, target_off) if target_off is not None else None
        if nested is None:
            raise ValueError("MH_FILESET kernelcache: could not parse the embedded "
                              "kernel/kext Mach-O (set FUZZ_MACHO_ENTRY to pick one; "
                              f"available: {', '.join(filesets) or 'none found'})")
        parsed = nested

    if parsed:
        arch = arch_override or parsed["arch"]
        segments = sorted(parsed["segments"], key=lambda s: s[0])
        if not segments:
            raise ValueError("no loadable segments found")
        entry = parsed["entry"]
        if entry is None:
            entry = min(v for v, _, _ in segments)
            print(f"WARNING: no entry point in headers (no LC_UNIXTHREAD); "
                  f"defaulting to lowest segment address {hex(entry)}")
        total_bytes = sum(m for _, _, m in segments)
        if total_bytes > MAX_IMAGE_SPAN:
            raise ValueError(f"segments total {total_bytes:#x} bytes, over the "
                              f"{MAX_IMAGE_SPAN:#x} cap (set FUZZ_MAX_IMAGE_SPAN to raise it)")
        return arch, entry, segments

    # Flat/raw image: no header to go on. Guess arch from the target type
    # the GUI passes us, honour FUZZ_ARCH to override, default to x64.
    if arch_override:
        arch = arch_override
    else:
        ttype = os.environ.get("FUZZ_TARGET_TYPE", "").lower()
        arch = "arm" if "firmware" in ttype or "arm" in ttype or "mips" in ttype else "x64"
    base = int(os.environ.get("FUZZ_BASE_ADDR", "0x100000"), 0)
    return arch, base, [(base, data, len(data))]


ARCH_INFO = {
    "x86": (UC_ARCH_X86, UC_MODE_32, UC_X86_REG_EIP, UC_X86_REG_ESP),
    "x64": (UC_ARCH_X86, UC_MODE_64, UC_X86_REG_RIP, UC_X86_REG_RSP),
    "arm": (UC_ARCH_ARM, UC_MODE_ARM, UC_ARM_REG_PC, UC_ARM_REG_SP),
    "arm64": (UC_ARCH_ARM64, UC_MODE_ARM, UC_ARM64_REG_PC, UC_ARM64_REG_SP),
}


def flatten(segments):
    """Concatenate every segment's content into one buffer (for mutation
    and crash-file storage) plus a (vaddr, start, length) map to split it
    back apart for writing into the right place in memory."""
    flat = bytearray()
    bounds = []
    for vaddr, content, _memsz in segments:
        bounds.append((vaddr, len(flat), len(content)))
        flat += content
    return bytes(flat), bounds


def mutate(flat, rate, rng):
    buf = bytearray(flat)
    n = max(1, int(len(buf) * rate))
    offsets = rng.sample(range(len(buf)), min(n, len(buf)))
    for off in offsets:
        if rng.random() < 0.5:
            buf[off] ^= 1 << rng.randrange(8)   # bit flip
        else:
            buf[off] = rng.randrange(256)        # byte substitution
    return bytes(buf), offsets


def setup_thread_state(uc, tls_base=0x70040000, tls_size=0x4000):
    """Maps a small zeroed region and points TPIDRRO_EL0 (and TPIDR_EL0) at
    it. On real Darwin/arm64e, pthread's per-thread TSD block is reached via
    `mrs x_, tpidrro_el0` + a fixed offset (e.g. errno, locale, dispatch
    queue state). Real framework/kernel code often touches this within the
    first few dozen instructions of almost any entry point -- with the
    register unset (reads as 0 in a fresh Unicorn context), that resolves
    to a near-NULL read and faults deterministically, independent of the
    fuzzed input. Call once per Uc instance, after mem-mapping segments and
    before reg_write(pc_reg, entry).

    Only meaningful for arm64; callers targeting x86/arm32 code should skip
    this (TPIDRRO_EL0 is arm64-specific).
    """
    from unicorn.arm64_const import UC_ARM64_REG_TPIDRRO_EL0, UC_ARM64_REG_TPIDR_EL0
    uc.mem_map(tls_base, tls_size)
    uc.mem_write(tls_base, b"\x00" * tls_size)
    uc.reg_write(UC_ARM64_REG_TPIDRRO_EL0, tls_base)
    uc.reg_write(UC_ARM64_REG_TPIDR_EL0, tls_base)
    return tls_base


def map_segments(uc, segments, bounds, flat):
    """mem_map each segment at its own page-aligned address (merging any
    page ranges that end up overlapping/adjacent), then write each
    segment's (possibly mutated) bytes from `flat` into place."""
    ranges = []
    for vaddr, _content, memsz in segments:
        ranges.append((align_down(vaddr), align_up(vaddr + max(memsz, 1))))
    ranges.sort()
    merged = []
    for start, end in ranges:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    for start, end in merged:
        uc.mem_map(start, end - start)
    for vaddr, start, length in bounds:
        if length:
            uc.mem_write(vaddr, flat[start:start + length])
    return merged


def run_once(arch, arch_tuple, segments, bounds, flat, entry, max_insns, timeout_us):
    uc_arch, mode, pc_reg, sp_reg = arch_tuple
    thumb = arch == "arm" and bool(entry & 1)
    uc = Uc(uc_arch, UC_MODE_THUMB if thumb else mode)
    if arch in ("arm64",):
        uc.ctl_set_cpu_model(UC_CPU_ARM64_MAX)  # default model lacks pointer-auth (PAC)

    merged = map_segments(uc, segments, bounds, flat)
    stack_base = align_up(max(end for _, end in merged) + PAGE)
    uc.mem_map(stack_base, STACK_SIZE)
    uc.reg_write(sp_reg, stack_base + STACK_SIZE - 0x100)
    uc.reg_write(pc_reg, entry & ~1 if thumb else entry)

    try:
        uc.emu_start(entry & ~1 if thumb else entry, 0, timeout=timeout_us, count=max_insns)
        return None
    except UcError as e:
        try:
            pc = uc.reg_read(pc_reg)
        except Exception:
            pc = -1
        return {"errno": e.errno, "error": str(e), "pc": hex(pc)}


def discover_macho_files(folder):
    """Every Mach-O file directly inside a Parsed Targets folder, sorted.
    Sniffs magic bytes rather than relying on a .macho extension -- real
    extracted framework binaries (e.g. "CoreGraphics") have none."""
    out = []
    for p in sorted(Path(folder).iterdir()):
        if not p.is_file():
            continue
        try:
            head = p.open("rb").read(4)
        except OSError:
            continue
        if len(head) == 4 and struct.unpack("<I", head)[0] in (MH_MAGIC_64, MH_MAGIC):
            out.append(p)
    return out


def fuzz_file(path, target_name, crash_root, iterations, max_insns, time_budget,
              mutate_rate, rng):
    """Load and fuzz a single file. Returns (ran, crashes) or None if it
    could not be loaded/emulated at all (prints why)."""
    print(f"--- {path} ---")
    try:
        arch, entry, segments = load_target(path)
    except Exception as e:
        print(f"ERROR: could not load target: {e}")
        return None

    if arch not in ARCH_INFO:
        print(f"ERROR: unsupported/unrecognised architecture '{arch}' "
              f"(set FUZZ_ARCH to one of {', '.join(ARCH_INFO)})")
        return None
    arch_tuple = ARCH_INFO[arch]
    flat, bounds = flatten(segments)
    print(f"arch={arch}  entry={hex(entry)}  {len(segments)} segment(s), "
          f"{flat.__len__()} bytes total, span {min(v for v,_,_ in segments):#x}"
          f"-{max(v+m for v,_,m in segments):#x}")

    crash_dir = crash_root / Path(path).stem
    crash_dir.mkdir(parents=True, exist_ok=True)

    seen = set()
    crashes = 0
    start = time.time()
    ran = 0
    for ran in range(1, iterations + 1):
        if time.time() - start > time_budget:
            print(f"time budget ({time_budget:.0f}s) reached after {ran - 1} iterations")
            break
        mutated, offsets = mutate(flat, mutate_rate, rng)
        try:
            crash = run_once(arch, arch_tuple, segments, bounds, mutated, entry, max_insns,
                              timeout_us=2_000_000)
        except Exception as e:
            print(f"ERROR: emulator setup failed: {e}")
            return None
        if crash:
            sig = (crash["errno"], crash["pc"])
            if sig not in seen:
                seen.add(sig)
                crashes += 1
                stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
                fname = f"{stamp}_{crashes}"
                (crash_dir / f"{fname}.bin").write_bytes(mutated)
                (crash_dir / f"{fname}.json").write_text(json.dumps({
                    "iteration": ran, "mutated_offsets": offsets, **crash,
                }, indent=2))
                print(f"CRASH #{crashes}  iter={ran}  pc={crash['pc']}  {crash['error']}")

    dur = time.time() - start
    print(f"=== {Path(path).name}: {ran} iterations, {crashes} unique crashes, {dur:.1f}s ===")
    return ran, crashes


def main():
    if len(sys.argv) < 2:
        print("usage: unicorn_fuzz.py <target path>")
        return 1
    target_path = Path(sys.argv[1])
    target_name = os.environ.get("FUZZ_TARGET_NAME", target_path.stem)
    print(f"Target: {target_name}  path={target_path}")

    if target_path.is_dir():
        macho_file = os.environ.get("FUZZ_MACHO_FILE")
        if macho_file:
            files = [target_path / macho_file]
        else:
            files = discover_macho_files(target_path)
        if not files:
            print(f"ERROR: no .macho files found in {target_path} "
                  f"(set FUZZ_MACHO_FILE to name one explicitly)")
            return 1
        print(f"{len(files)} .macho file(s) in this target; fuzzing each in turn")
    else:
        files = [target_path]

    iterations = int(os.environ.get("FUZZ_ITERATIONS", "2000"))
    max_insns = int(os.environ.get("FUZZ_MAX_INSNS", "20000"))
    time_budget = float(os.environ.get("FUZZ_TIME_BUDGET_S", "60"))
    mutate_rate = float(os.environ.get("FUZZ_MUTATE_RATE", "0.01"))
    seed = os.environ.get("FUZZ_SEED")
    rng = random.Random(int(seed) if seed else None)
    crash_root = Path(__file__).resolve().parent.parent / "crashes" / target_name

    total_ran = total_crashes = loaded_ok = 0
    for f in files:
        result = fuzz_file(f, target_name, crash_root, iterations, max_insns,
                            time_budget, mutate_rate, rng)
        if result is not None:
            loaded_ok += 1
            total_ran += result[0]
            total_crashes += result[1]

    print(f"=== done: {loaded_ok}/{len(files)} file(s) fuzzed, "
          f"{total_ran} total iterations, {total_crashes} total unique crashes ===")
    return 0 if loaded_ok else 1


if __name__ == "__main__":
    sys.exit(main())
