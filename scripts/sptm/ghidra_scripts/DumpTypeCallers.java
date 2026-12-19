// Enumerate callers of SPTM type-state functions and decompile each caller,
// to trace who retypes pages and who reads/invalidates type-specific data.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.util.task.ConsoleTaskMonitor;
import java.util.LinkedHashSet;
import java.util.Set;

public class DumpTypeCallers extends GhidraScript {
    private static final long[] TARGETS = {
        0xfffffff0270e0ba0L, // type_specific_data_accessor
        0xfffffff0270ed46cL, // type0_retype_handler (no-op)
    };

    @Override
    public void run() throws Exception {
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        ConsoleTaskMonitor monitor = new ConsoleTaskMonitor();

        for (long t : TARGETS) {
            Address ta = toAddr(t);
            Function target = currentProgram.getFunctionManager().getFunctionContaining(ta);
            println("\n===== target " + ta + " -> " + (target == null ? "none" : target.getName()) + " =====");
            if (target == null) continue;

            Set<Function> callers = new LinkedHashSet<>();
            for (Reference r : getReferencesTo(target.getEntryPoint())) {
                Function c = currentProgram.getFunctionManager().getFunctionContaining(r.getFromAddress());
                if (c != null) callers.add(c);
            }
            println("callers: " + callers.size());
            for (Function c : callers) {
                println("  caller " + c.getEntryPoint() + " " + c.getName() + " size=" + c.getBody().getNumAddresses());
            }
            for (Function c : callers) {
                DecompileResults res = decomp.decompileFunction(c, 60, monitor);
                println("\n----- caller " + c.getEntryPoint() + " " + c.getName() + " -----");
                if (res != null && res.decompileCompleted()) {
                    println(res.getDecompiledFunction().getC());
                } else {
                    println("decompile failed");
                }
            }
        }
        decomp.dispose();
    }
}
