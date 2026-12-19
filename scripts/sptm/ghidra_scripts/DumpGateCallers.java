// For gate-word writers that OR caller-supplied or config-derived values in,
// list their callers and decompile the writers themselves.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.util.task.ConsoleTaskMonitor;
import java.util.LinkedHashSet;
import java.util.Set;

public class DumpGateCallers extends GhidraScript {
    private static final long[] WRITERS = {
        0xfffffff0270e17e8L, // gate |= param_1
        0xfffffff0270bd628L, // gate |= uVar1
        0xfffffff0270eaed0L, // gate |= 0x400000 (bit the retype path tests as a relaxation)
    };

    @Override
    public void run() throws Exception {
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        ConsoleTaskMonitor monitor = new ConsoleTaskMonitor();

        for (long w : WRITERS) {
            Address wa = toAddr(w);
            Function fn = currentProgram.getFunctionManager().getFunctionContaining(wa);
            println("\n===== writer " + wa + " -> " + (fn == null ? "none" : fn.getName()) + " =====");
            if (fn == null) continue;

            Set<Function> callers = new LinkedHashSet<>();
            for (Reference r : getReferencesTo(fn.getEntryPoint())) {
                Function c = currentProgram.getFunctionManager().getFunctionContaining(r.getFromAddress());
                if (c != null) callers.add(c);
            }
            println("callers: " + callers.size());
            for (Function c : callers) {
                println("  caller " + c.getEntryPoint() + " " + c.getName() + " size=" + c.getBody().getNumAddresses());
            }

            DecompileResults res = decomp.decompileFunction(fn, 60, monitor);
            println("\n----- writer body " + fn.getEntryPoint() + " -----");
            if (res != null && res.decompileCompleted()) {
                println(res.getDecompiledFunction().getC());
            } else {
                println("decompile failed");
            }
        }
        decomp.dispose();
    }
}
