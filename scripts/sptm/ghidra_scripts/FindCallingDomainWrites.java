// Find every store instruction that writes to a per-CPU context offset of 0xb00
// (the calling_domain byte that retype checks), and the function containing each.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import java.util.LinkedHashMap;
import java.util.Map;

public class FindCallingDomainWrites extends GhidraScript {
    @Override
    public void run() throws Exception {
        Map<String, Integer> perFunc = new LinkedHashMap<>();
        InstructionIterator it = currentProgram.getListing().getInstructions(true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            String m = ins.getMnemonicString().toLowerCase();
            if (!(m.startsWith("str") || m.startsWith("stur") || m.startsWith("stp"))) continue;
            String rep = ins.toString();
            if (!rep.contains("#0xb00]") && !rep.contains("#0xb00,") && !rep.contains("#0xb00 ]")) continue;
            Function fn = currentProgram.getFunctionManager().getFunctionContaining(ins.getAddress());
            String fname = fn == null ? "none" : fn.getEntryPoint() + " " + fn.getName();
            println("  " + ins.getAddress() + "  " + rep + "   in " + fname);
            perFunc.merge(fname, 1, Integer::sum);
        }
        println("\nfunctions storing to +0xb00: " + perFunc.size());
    }
}
