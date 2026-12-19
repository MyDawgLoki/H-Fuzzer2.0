// Dump the dispatch permission table: for each target domain and endpoint, the
// target pointer and the permission mask that the gated transitions test.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryAccessException;

public class DumpPermMasks extends GhidraScript {
    private static final long PTR_SLOT = 0xfffffff02709dea8L;
    private static final long FALLBACK_BASE = -0xfd8f62ab8L;
    private static final long DOMAIN_STRIDE = 0x1e0L;
    private static final long ENDPOINT_STRIDE = 0x18L;
    private static final int ENDPOINTS = 20;
    private static final int MAX_DOMAIN = 0x40;

    @Override
    public void run() throws Exception {
        Address slot = toAddr(PTR_SLOT);
        MemoryBlock sb = currentProgram.getMemory().getBlock(slot);
        println("slot " + slot + " block=" + (sb == null ? "none" : sb.getName())
            + " write=" + (sb != null && sb.isWrite()));
        long primary = getLong(slot);
        println("primary base (*slot) = 0x" + Long.toHexString(primary));
        println("fallback base = 0x" + Long.toHexString(FALLBACK_BASE));
        println("domain endpoint target mask");
        for (int d = 0; d <= MAX_DOMAIN; d++) {
            long base = (d == 1 || d == 2) ? primary + d * DOMAIN_STRIDE : FALLBACK_BASE + d * DOMAIN_STRIDE;
            for (int ep = 0; ep < ENDPOINTS; ep++) {
                Address ea = toAddr(base + ep * ENDPOINT_STRIDE);
                try {
                    long target = getLong(ea);
                    long mask = getLong(ea.add(8));
                    if (target != 0 || mask != 0) {
                        println(String.format("%3d %2d 0x%x 0x%x", d, ep, target, mask));
                    }
                } catch (MemoryAccessException ex) {
                    // unmapped entry, skip
                }
            }
        }
    }
}
