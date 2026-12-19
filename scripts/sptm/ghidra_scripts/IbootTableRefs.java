// List references to the iBoot dispatch-table global and the 0x1224 entry, and
// decompile the functions that reference them (capped), to find the dispatcher.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.util.task.ConsoleTaskMonitor;
import java.util.LinkedHashSet;
import java.util.Set;

public class IbootTableRefs extends GhidraScript {
    private static final long[] ADDRS = {0x4b3b18L, 0x286d48L, 0x286d20L};
    private static final int MAX_DECOMP = 6;

    @Override
    public void run() throws Exception {
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        ConsoleTaskMonitor monitor = new ConsoleTaskMonitor();

        Set<Function> funcs = new LinkedHashSet<>();
        for (long a : ADDRS) {
            Address addr = toAddr(a);
            println("===== refs to " + addr + " =====");
            for (Reference r : getReferencesTo(addr)) {
                Function fn = currentProgram.getFunctionManager().getFunctionContaining(r.getFromAddress());
                String fname = fn == null ? "no-function" : fn.getEntryPoint() + " " + fn.getName();
                println("  from " + r.getFromAddress() + " in " + fname + " type=" + r.getReferenceType());
                if (fn != null) funcs.add(fn);
            }
        }
        println("referencing functions: " + funcs.size());

        int n = 0;
        for (Function fn : funcs) {
            if (n++ >= MAX_DECOMP) break;
            DecompileResults res = decomp.decompileFunction(fn, 60, monitor);
            println("\n----- " + fn.getEntryPoint() + " " + fn.getName() + " -----");
            if (res != null && res.decompileCompleted()) {
                println(res.getDecompiledFunction().getC());
            } else {
                println("decompile failed");
            }
        }
        decomp.dispose();
    }
}
