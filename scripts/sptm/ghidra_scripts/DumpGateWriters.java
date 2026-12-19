// Find every reference to the retype feature-gate word and to the per-type table,
// mark which are writes, and decompile the functions containing those writes.
// Also list plain (non-atomic) stores inside the second retype caller.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.Reference;
import ghidra.util.task.ConsoleTaskMonitor;
import java.util.LinkedHashSet;
import java.util.Set;

public class DumpGateWriters extends GhidraScript {
    private static final long[] ADDRS = {
        0xfffffff027116140L, // feature gate word
        0xfffffff02709e240L, // per-type table base
    };

    @Override
    public void run() throws Exception {
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        ConsoleTaskMonitor monitor = new ConsoleTaskMonitor();

        for (long a : ADDRS) {
            Address addr = toAddr(a);
            println("\n===== refs to " + addr + " =====");
            Set<Function> writers = new LinkedHashSet<>();
            for (Reference r : getReferencesTo(addr)) {
                Function fn = currentProgram.getFunctionManager().getFunctionContaining(r.getFromAddress());
                String fname = fn == null ? "none" : fn.getEntryPoint() + " " + fn.getName();
                println("  from " + r.getFromAddress() + " in " + fname + " type=" + r.getReferenceType());
                if (r.getReferenceType().isWrite() && fn != null) writers.add(fn);
            }
            println("  writer functions: " + writers.size());
            for (Function fn : writers) {
                DecompileResults res = decomp.decompileFunction(fn, 60, monitor);
                println("\n----- writer " + fn.getEntryPoint() + " " + fn.getName() + " -----");
                if (res != null && res.decompileCompleted()) {
                    println(res.getDecompiledFunction().getC());
                } else {
                    println("decompile failed");
                }
            }
        }

        Function c2 = currentProgram.getFunctionManager().getFunctionAt(toAddr(0xfffffff0270fff5cL));
        println("\n===== plain stores in caller2 " + toAddr(0xfffffff0270fff5cL) + " =====");
        if (c2 != null) {
            InstructionIterator it = currentProgram.getListing().getInstructions(c2.getBody(), true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                String m = ins.getMnemonicString().toLowerCase();
                if (m.startsWith("str") || m.startsWith("stur") || m.startsWith("stp")) {
                    println("  " + ins.getAddress() + "  " + ins.toString());
                }
            }
        }
        decomp.dispose();
    }
}
