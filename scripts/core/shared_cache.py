"""Lazy dyld shared-cache mapper for Unicorn harnesses.

A binary extracted from the dyld shared cache (any ARM64e iOS system
framework) keeps its original shared-cache virtual addresses, but most of
its real work -- objc_msgSend, libSystem calls, PAC-auth stubs, calls into
other frameworks -- branches to code that lives in *other* regions of the
shared cache, not in the extracted file's own segments. A harness that
only maps the extracted binary's own segments will fault (UC_ERR_FETCH/
READ_UNMAPPED) almost immediately once real code runs.

This module parses every subcache file next to a split dyld_shared_cache
(iOS 15+ splits the cache into dyld_shared_cache_<arch>, .01, .02, ...,
.NN.dylddata, .NN.dyldreadonly) and builds an address-range -> (file,
file_offset) index from each subcache's own header mapping table -- each
subcache is itself a self-contained mini dyld cache with absolute VM
addresses in its own mapping entries, so no cross-file offset math is
needed.

Usage:
    index = build_region_index(main_cache_path)
    install_lazy_mapper(uc, index)   # call once, before emu_start/uc_afl_fuzz

On any UC_ERR_FETCH_UNMAPPED / READ_UNMAPPED / WRITE_UNMAPPED, the hook
looks the faulting address up in the index, maps the covering chunk (page
-aligned, in CHUNK-sized pieces so one fault pulls in a useful amount of
code/data rather than a single page) straight from the right subcache
file, and tells Unicorn to retry the access. Chunks already mapped are
tracked so repeat faults in the same region are O(1) after the first.
"""
import struct
from pathlib import Path

try:
    from unicorn import (UC_HOOK_MEM_FETCH_UNMAPPED, UC_HOOK_MEM_READ_UNMAPPED,
                          UC_HOOK_MEM_WRITE_UNMAPPED, UC_PROT_EXEC, UC_PROT_READ,
                          UC_PROT_WRITE)
except ImportError:
    UC_HOOK_MEM_FETCH_UNMAPPED = UC_HOOK_MEM_READ_UNMAPPED = UC_HOOK_MEM_WRITE_UNMAPPED = None
    UC_PROT_EXEC = UC_PROT_READ = UC_PROT_WRITE = None

MAGIC_PREFIX = b"dyld_v1"
# Must match the page granularity used elsewhere (unicorn_fuzz.map_segments
# uses 0x1000) -- keeping every mapper on the same alignment means two
# independently-computed page ranges are always either identical or
# disjoint, never partially overlapping, so mem_map can never collide with
# memory something else already mapped.
CHUNK = 0x1000


def _align_down(x, a):
    return x & ~(a - 1)


def _parse_header_mappings(data):
    """Returns a list of (vmaddr, size, file_offset, max_prot) for one
    subcache file's own header, or [] if it doesn't look like a dyld cache."""
    if data[:len(MAGIC_PREFIX)] != MAGIC_PREFIX:
        return []
    mapping_offset, mapping_count = struct.unpack_from("<II", data, 16)
    out = []
    for i in range(mapping_count):
        off = mapping_offset + i * 32
        if off + 32 > len(data):
            break
        addr, size, file_off, max_prot, _init_prot = struct.unpack_from("<QQQII", data, off)
        out.append((addr, size, file_off, max_prot))
    return out


def discover_subcache_files(main_cache_path):
    """The main cache file plus every sibling subcache file that shares its
    name as a prefix (<name>.01, <name>.02, ..., <name>.NN.dylddata, ...)."""
    main_cache_path = Path(main_cache_path)
    files = [main_cache_path]
    prefix = main_cache_path.name + "."
    if main_cache_path.parent.is_dir():
        for p in sorted(main_cache_path.parent.iterdir()):
            if p.is_file() and p.name.startswith(prefix):
                files.append(p)
    return files


def build_region_index(main_cache_path):
    """Scans the main cache file and every subcache next to it. Returns a
    sorted list of (vmaddr_start, vmaddr_end, file_path, file_offset,
    max_prot) covering every mapped region in the whole shared cache."""
    regions = []
    for f in discover_subcache_files(main_cache_path):
        try:
            with open(f, "rb") as fh:
                header = fh.read(0x400)
        except OSError:
            continue
        for addr, size, file_off, max_prot in _parse_header_mappings(header):
            if size:
                regions.append((addr, addr + size, str(f), file_off, max_prot))
    regions.sort(key=lambda r: r[0])
    return regions


def find_region(index, addr):
    """Linear scan is fine here: index has on the order of dozens of
    entries (one or two mappings per subcache file), not thousands."""
    for start, end, path, file_off, max_prot in index:
        if start <= addr < end:
            return start, end, path, file_off, max_prot
    return None


def install_lazy_mapper(uc, index, verbose=False):
    """Installs UC_HOOK_MEM_*_UNMAPPED hooks that fault in shared-cache
    pages on demand from the right subcache file. Call once, after the
    extracted binary's own segments are mapped and before emulation
    starts. Returns the set of already-mapped chunk base addresses (for
    inspection/debugging) -- the hook mutates it as it maps more."""
    if UC_HOOK_MEM_FETCH_UNMAPPED is None:
        raise RuntimeError("unicorn is not installed")

    mapped_chunks = set()
    _file_cache = {}

    def _read_at(path, offset, length):
        fh = _file_cache.get(path)
        if fh is None:
            fh = open(path, "rb")
            _file_cache[path] = fh
        fh.seek(offset)
        return fh.read(length)

    def _prot_flags(max_prot):
        flags = 0
        if max_prot & 1:
            flags |= UC_PROT_READ
        if max_prot & 2:
            flags |= UC_PROT_WRITE
        if max_prot & 4:
            flags |= UC_PROT_EXEC
        return flags or UC_PROT_READ

    def on_unmapped(uc, access, address, size, value, data):
        region = find_region(index, address)
        if region is None:
            if verbose:
                print(f"[shared_cache] no region covers fault at {address:#x}")
            return False

        start, end, path, file_off, max_prot = region
        chunk_base = _align_down(address, CHUNK)
        # Don't let the chunk straddle outside this region's own bounds.
        chunk_base = max(chunk_base, _align_down(start, CHUNK))
        chunk_end = min(chunk_base + CHUNK, end)
        if chunk_base in mapped_chunks:
            # Already mapped but access still failed -> genuinely out of
            # bounds/protection, not something more mapping will fix.
            return False

        try:
            uc.mem_map(chunk_base, CHUNK, _prot_flags(max_prot))
        except Exception as e:
            if verbose:
                print(f"[shared_cache] mem_map({chunk_base:#x}) failed: {e}")
            return False

        file_offset_for_chunk = file_off + (chunk_base - start)
        content = _read_at(path, file_offset_for_chunk, chunk_end - chunk_base)
        if content:
            uc.mem_write(chunk_base, content.ljust(chunk_end - chunk_base, b"\x00"))
        mapped_chunks.add(chunk_base)
        if verbose:
            print(f"[shared_cache] mapped {chunk_base:#x}-{chunk_base+CHUNK:#x} "
                  f"from {Path(path).name}+{file_offset_for_chunk:#x}")
        return True

    uc.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED | UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED,
                on_unmapped)
    return mapped_chunks
