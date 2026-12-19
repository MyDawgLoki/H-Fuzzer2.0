// Decompile the function that writes the calling_domain byte (+0xb00) in the
// domain-dispatch path, plus the other 8-byte writer of that offset.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.util.task.ConsoleTaskMonitor;

public class DumpDomainDispatch extends GhidraScript {
    private static final long[] FUNCS = {
        0xfffffff0270f253cL,
        0xfffffff0270a6770L,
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
