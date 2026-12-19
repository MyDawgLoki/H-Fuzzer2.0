// Find every reference to the dispatch permission-table pointer slot, and decompile
// the functions that write it, so we can see how domains 1 and 2 get populated at boot.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.util.task.ConsoleTaskMonitor;
import java.util.LinkedHashSet;
import java.util.Set;

public class DumpPermTableWriters extends GhidraScript {
    @Override
    public void run() throws Exception {
        Address slot = toAddr(0xfffffff02709dea8L);
        println("===== refs to " + slot + " =====");
        Set<Function> writers = new LinkedHashSet<>();
        for (Reference r : getReferencesTo(slot)) {
            Function fn = currentProgram.getFunctionManager().getFunctionContaining(r.getFromAddress());
            String fname = fn == null ? "none" : fn.getEntryPoint() + " " + fn.getName();
            println("  from " + r.getFromAddress() + " in " + fname + " type=" + r.getReferenceType());
            if (fn != null && r.getReferenceType().isWrite()) {
                writers.add(fn);
            }
        }
        println("writer-candidate functions: " + writers.size());

        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        ConsoleTaskMonitor monitor = new ConsoleTaskMonitor();
        for (Function fn : writers) {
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
