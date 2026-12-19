// Dump the domain-dispatch state machine: for each (state, event) the next state,
// handler, calling-domain byte and metadata, plus the memory permissions of the table.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryAccessException;

public class DumpDispatchTable extends GhidraScript {
    private static final long BASE = 0xfffffff02701f808L;
    private static final int STATES = 23;   // state check: state <= 0x16
    private static final int EVENTS = 15;  // event check: event <= 0xe
    private static final int STATE_STRIDE = 0x1e0;
    private static final int EVENT_STRIDE = 0x20;

    @Override
    public void run() throws Exception {
        Address base = toAddr(BASE);
        MemoryBlock blk = currentProgram.getMemory().getBlock(base);
        println("table block=" + (blk == null ? "none" : blk.getName())
            + " read=" + (blk != null && blk.isRead()) + " write=" + (blk != null && blk.isWrite()));
        println("state event next handler domain metadata");
        for (int s = 0; s < STATES; s++) {
            for (int e = 0; e < EVENTS; e++) {
                Address ea = base.add((long) s * STATE_STRIDE + (long) e * EVENT_STRIDE);
                try {
                    int next = getByte(ea) & 0xff;
                    long handler = getLong(ea.add(8));
                    int domain = getByte(ea.add(0x10)) & 0xff;
                    long meta = getLong(ea.add(0x18));
                    println(String.format("%2d %2d %3d %s 0x%02x 0x%x", s, e, next,
                        Long.toHexString(handler), domain, meta));
                } catch (MemoryAccessException ex) {
                    println(String.format("%2d %2d unreadable at %s", s, e, ea));
                }
            }
        }
    }
}
