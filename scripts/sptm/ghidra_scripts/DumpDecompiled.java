// Decompile a list of functions (by any address inside them) to pseudo-C
// via Ghidra's real decompiler, instead of hand-tracing raw disassembly
// instruction-by-instruction with capstone the way this project did for
// most of a session. Edit the `targets` map below to whatever addresses
// are of current interest, then run via export_ghidra_memory.ps1's
// pattern (swap -postScript ExportFixedMemory.java for this one).
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.app.script.GhidraScript;
import ghidra.util.task.ConsoleTaskMonitor;
import java.util.LinkedHashMap;
import java.util.Map;

public class DumpDecompiled extends GhidraScript {
    @Override
    public void run() throws Exception {
        // name -> any address inside the function of interest (hex, no 0x)
        Map<String, Long> targets = new LinkedHashMap<>();
        targets.put("gmmu_tlbi", 0xfffffff0270f9890L);
        targets.put("mte_tag_runtime_check", 0xfffffff02710_39d0L);
        targets.put("domain_dispatch", 0xfffffff0270f2540L);
        targets.put("panic_log_outer_entry", 0xfffffff027104fd8L);
        targets.put("vsnprintf_core_or_similar", 0xfffffff0270b0540L);
        targets.put("generic_memmove_util", 0xfffffff0270afef0L);
        targets.put("violation_name_lookup", 0xfffffff027105040L);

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
