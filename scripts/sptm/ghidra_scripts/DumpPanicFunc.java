// Decompile SPTM's own panic() implementation and the generic
// memmove/strlen-family utilities it calls into, to find the real root
// cause of the crash inside its message-formatting path precisely,
// instead of continuing to hand-trace raw disassembly.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.app.script.GhidraScript;
import ghidra.util.task.ConsoleTaskMonitor;
import java.util.LinkedHashMap;
import java.util.Map;

public class DumpPanicFunc extends GhidraScript {
    @Override
    public void run() throws Exception {
        Map<String, Long> targets = new LinkedHashMap<>();
        targets.put("sptm_panic_impl", 0xfffffff02710_50dcL);
        targets.put("panic_arg_collector", 0xfffffff02710_511cL);
        targets.put("memmove_or_strlen_caller", 0xfffffff0270b_12e8L);
        targets.put("format_dispatch_loop", 0xfffffff0270b_0600L);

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
