// Decompile the type-specific retype-validation handler dispatched via
// gmmu_tlbi's function-pointer table (PTR_FUN_fffffff02709e2b0), for the
// current_type=0 (SPTM_UNTYPED) entry, to find the exact precondition
// for its "type class ... does not match" panic message.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.app.script.GhidraScript;
import ghidra.util.task.ConsoleTaskMonitor;

public class DumpTypeHandler extends GhidraScript {
    @Override
    public void run() throws Exception {
        Address a = toAddr(0xfffffff0270ed46cL);
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        ConsoleTaskMonitor monitor = new ConsoleTaskMonitor();

        Function f = currentProgram.getFunctionManager().getFunctionContaining(a);
        println("\n----- type0_retype_handler @ " + a + " -----");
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
