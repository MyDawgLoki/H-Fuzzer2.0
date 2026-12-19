// Find the "BootKC-rs" string in the kernelcache, list every reference to it,
// and decompile the functions that reference it (capped), to find the kernel side
// that hands the boot-supplied RO region to SPTM.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.util.task.ConsoleTaskMonitor;
import java.util.LinkedHashSet;
import java.util.Set;

public class BootKCRsXrefs extends GhidraScript {
    private static final String NEEDLE = "BootKC-rs";
    private static final int MAX_DECOMP = 8;

    @Override
    public void run() throws Exception {
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        ConsoleTaskMonitor monitor = new ConsoleTaskMonitor();

        Set<Address> stringAddrs = new LinkedHashSet<>();
        for (Data d : currentProgram.getListing().getDefinedData(true)) {
            if (!d.hasStringValue()) continue;
            Object v = d.getValue();
            String s = v == null ? "" : v.toString();
            if (s.contains(NEEDLE)) {
                println("string " + d.getAddress() + "  " + s);
                stringAddrs.add(d.getAddress());
            }
        }
        println("matching string definitions: " + stringAddrs.size());

        Set<Function> referencing = new LinkedHashSet<>();
        for (Address sa : stringAddrs) {
            for (Reference r : getReferencesTo(sa)) {
                Function fn = currentProgram.getFunctionManager().getFunctionContaining(r.getFromAddress());
                String fname = fn == null ? "no-function" : fn.getEntryPoint() + " " + fn.getName();
                println("  ref " + r.getFromAddress() + " -> " + sa + " in " + fname + " type=" + r.getReferenceType());
                if (fn != null) referencing.add(fn);
            }
        }
        println("referencing functions: " + referencing.size());

        int n = 0;
        for (Function fn : referencing) {
            if (n++ >= MAX_DECOMP) break;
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
