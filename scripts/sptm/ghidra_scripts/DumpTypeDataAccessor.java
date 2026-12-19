// Decompile the type-specific-data accessor gmmu_tlbi calls directly
// (FUN_fffffff0270e0ba0), the likely real source of the "type class ...
// does not match" panic (its wording -- "type-specific-data trying to be
// retrieved" -- matches this call's own purpose exactly).
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.app.script.GhidraScript;
import ghidra.util.task.ConsoleTaskMonitor;

public class DumpTypeDataAccessor extends GhidraScript {
    @Override
    public void run() throws Exception {
        Address a = toAddr(0xfffffff0270e0ba0L);
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        ConsoleTaskMonitor monitor = new ConsoleTaskMonitor();

        Function f = currentProgram.getFunctionManager().getFunctionContaining(a);
        println("\n----- type_specific_data_accessor @ " + a + " -----");
        if (f == null) {
            println("(no function recognized containing this address)");
            return;
        }
        println("real function entry: " + f.getEntryPoint() + "  name: " + f.getName());
        DecompileResults res = decomp.decompileFunction(f, 60, monitor);
        if (res != null && res.decompileCompleted()) {
            println(res.getDecompiledFunction().getC());
        } else {
            println("decompile failed: " + (res != null ? res.getErrorMessage() : "null result"));
        }
        decomp.dispose();
    }
}
