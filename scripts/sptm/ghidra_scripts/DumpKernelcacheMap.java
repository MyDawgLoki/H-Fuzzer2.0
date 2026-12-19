// Map the decoded kernelcache: memory blocks, and defined strings that name the
// boot kernel collection or SPTM dispatch, so the boot-supplied permission region can be located.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.listing.Data;
import ghidra.program.model.mem.MemoryBlock;
import java.util.Locale;

public class DumpKernelcacheMap extends GhidraScript {
    private static final String[] NEEDLES = {"BootKC", "bootkc", "sptm", "SPTM", "dispatch", "domain"};

    @Override
    public void run() throws Exception {
        println("===== memory blocks =====");
        for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
            println(String.format("  %-24s %s-%s size=0x%x r=%b w=%b x=%b",
                b.getName(), b.getStart(), b.getEnd(), b.getSize(), b.isRead(), b.isWrite(), b.isExecute()));
        }

        println("\n===== strings matching needles =====");
        int hits = 0;
        for (Data d : currentProgram.getListing().getDefinedData(true)) {
            if (!d.hasStringValue()) continue;
            String s = d.getDefaultValueRepresentation();
            if (s == null) continue;
            String low = s.toLowerCase(Locale.ROOT);
            for (String n : NEEDLES) {
                if (low.contains(n.toLowerCase(Locale.ROOT))) {
                    println("  " + d.getAddress() + "  " + s);
                    hits++;
                    break;
                }
            }
            if (hits > 400) { println("  ... truncated"); return; }
        }
        println("string hits: " + hits);
    }
}
