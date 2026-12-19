// Decompile the two ungated early-boot dispatch handlers reached from state 0, to see
// whether they populate the domain permission table.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.util.task.ConsoleTaskMonitor;

public class DumpEarlyDispatchHandlers extends GhidraScript {
    private static final long[] FUNCS = {
        0xfffffff0270a70a8L,
        0xfffffff0270a6a5cL,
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
