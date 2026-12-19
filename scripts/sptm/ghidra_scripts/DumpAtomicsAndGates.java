// Inventory atomic/exclusive instructions in the retype-path functions, and
// report whether the feature-gate and FTE-state globals live in writable memory.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.mem.MemoryBlock;

public class DumpAtomicsAndGates extends GhidraScript {
    private static final long[] FUNCS = {
        0xfffffff0270f988cL, // sptm_retype core (caller 1)
        0xfffffff0270fff5cL, // caller 2
        0xfffffff0271039ccL, // caller 3 (type-class-mismatch panic site)
    };
    private static final long[] GLOBALS = {
        0xfffffff027116140L, // feature/config gate bits
        0xfffffff02709e240L, // per-type table (FTE class/state base)
        0xfffffff02709e208L, // frame-region lower bound
    };

    @Override
    public void run() throws Exception {
        for (long f : FUNCS) {
            Function fn = currentProgram.getFunctionManager().getFunctionAt(toAddr(f));
            println("\n===== " + toAddr(f) + " " + (fn == null ? "no function" : fn.getName()) + " =====");
            if (fn == null) continue;
            InstructionIterator it = currentProgram.getListing().getInstructions(fn.getBody(), true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                String m = ins.getMnemonicString().toLowerCase();
                if (m.startsWith("ldx") || m.startsWith("stx") || m.startsWith("ldax") || m.startsWith("stlx")
                        || m.startsWith("cas") || m.startsWith("swp") || m.startsWith("ldadd")
                        || m.startsWith("stadd") || m.startsWith("ldset") || m.startsWith("ldclr")
                        || m.startsWith("dmb") || m.startsWith("dsb")) {
                    println("  " + ins.getAddress() + "  " + ins.toString());
                }
            }
        }
        for (long g : GLOBALS) {
            Address a = toAddr(g);
            MemoryBlock b = currentProgram.getMemory().getBlock(a);
            println("\nglobal " + a + " block=" + (b == null ? "none" : b.getName())
                + " read=" + (b != null && b.isRead()) + " write=" + (b != null && b.isWrite())
                + " exec=" + (b != null && b.isExecute()));
        }
    }
}
