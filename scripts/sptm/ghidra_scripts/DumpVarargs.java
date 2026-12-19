// Decompile the varargs-forwarding helper functions sptm_panic_impl
// calls into, to fully understand the va_list-style chain construction
// so a harness can replicate it correctly instead of guessing register
// values one symptom at a time.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.app.script.GhidraScript;
import ghidra.util.task.ConsoleTaskMonitor;
import java.util.LinkedHashMap;
import java.util.Map;

public class DumpVarargs extends GhidraScript {
    @Override
    public void run() throws Exception {
        Map<String, Long> targets = new LinkedHashMap<>();
        targets.put("arg_collector_FUN_104db4", 0xfffffff027104_db4L);
        targets.put("FUN_0cce50", 0xfffffff0270c_ce50L);
        targets.put("wrapper_entry_0510fc", 0xfffffff02710_50fcL);
        targets.put("wrapper_entry_05110c", 0xfffffff02710_510cL);

        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        ConsoleTaskMonitor monitor = new ConsoleTaskMonitor();

        for (Map.Entry<String, Long> e : targets.entrySet()) {
            Address a = toAddr(e.getValue());
            Function f = currentProgram.getFunctionManager().getFunctionContaining(a);
            println("\n----- " + e.getKey() + " @ " + a + " -----");
            if (f == null) {
                println("(no function recognized containing this address)");
                continue;
            }
            println("real function entry: " + f.getEntryPoint() + "  name: " + f.getName());
            DecompileResults res = decomp.decompileFunction(f, 60, monitor);
            if (res != null && res.decompileCompleted()) {
                println(res.getDecompiledFunction().getC());
            } else {
                println("decompile failed: " + (res != null ? res.getErrorMessage() : "null result"));
            }
        }
        decomp.dispose();
    }
}
