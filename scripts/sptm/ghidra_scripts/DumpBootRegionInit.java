// Decompile the helper SPTM calls on the BootKC read-only region right after it sets
// the permission-table base, to see whether it zeroes the region or fills it.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.util.task.ConsoleTaskMonitor;

public class DumpBootRegionInit extends GhidraScript {
    private static final long[] FUNCS = {
        0xfffffff0270afba0L,
    };

    @Override
    public void run() throws Exception {
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        ConsoleTaskMonitor monitor = new ConsoleTaskMonitor();
        for (long f : FUNCS) {
            Address a = toAddr(f);
            Function fn = currentProgram.getFunctionManager().getFunctionContaining(a);
            println("\n----- " + a + " " + (fn == null ? "none" : fn.getName()) + " -----");
            if (fn == null) continue;
            DecompileResults res = decomp.decompileFunction(fn, 60, monitor);
            if (res != null && res.decompileCompleted()) {
                println(res.getDecompiledFunction().getC());
            } else {
                println("decompile failed");
            }
        }
        decomp.dispose();
    }
}
