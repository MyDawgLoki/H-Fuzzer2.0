// Extract specific thunk functions by address for detailed analysis.
// Args: <outDir> <tag> <addr1> [<addr2> ...]
// Example: ExtractThunkFunctions.java ./logs 2701 fffffe000b265500 fffffe000b2660a0

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

import java.io.FileWriter;
import java.io.PrintWriter;

public class ExtractThunkFunctions extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outDir = args.length > 0 ? args[0] : "./logs";
        String tag = args.length > 1 ? args[1] : "build";
        new java.io.File(outDir).mkdirs();

        PrintWriter out = new PrintWriter(new FileWriter(outDir + "/" + tag + "_thunks.txt"));

        AddressFactory addrFactory = currentProgram.getAddressFactory();
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        out.println("===== THUNK FUNCTION ANALYSIS =====");
        out.println("Tag: " + tag);
        out.println();

        // Process each address argument after tag
        for (int i = 2; i < args.length; i++) {
            String addrStr = args[i];
            try {
                ghidra.program.model.address.Address addr = addrFactory.getAddress(addrStr);
                Function f = currentProgram.getFunctionManager().getFunctionAt(addr);

                if (f == null) {
                    out.println("ERROR: No function at " + addrStr);
                    out.println();
                    continue;
                }

                out.println("===== FUNCTION " + i + " =====");
                out.println("Address: " + f.getEntryPoint());
                out.println("Name: " + f.getName());
                out.println("Size: " + f.getSize() + " bytes");
                out.println();

                // Disassembly
                out.println("--- DISASSEMBLY ---");
                for (Instruction instr = getInstructionAt(f.getEntryPoint());
                     instr != null && f.getBody().contains(instr.getAddress());
                     instr = getInstructionAfter(instr)) {
                    out.println(instr.getAddress() + ": " + instr.toString());
                }
                out.println();

                // Decompiled C
                out.println("--- DECOMPILED C ---");
                DecompileResults res = decomp.decompileFunction(f, 60, monitor);
                if (res.decompileCompleted()) {
                    out.println(res.getDecompiledFunction().getC());
                } else {
                    out.println("(Decompilation failed)");
                }
                out.println();

                // Cross-references
                out.println("--- CROSS-REFERENCES (callers) ---");
                for (ghidra.program.model.symbol.Reference ref : getReferencesTo(f.getEntryPoint())) {
                    out.println("  " + ref.getFromAddress() + ": " + ref.getReferenceType());
                }
                out.println();

            } catch (Exception e) {
                out.println("ERROR processing " + addrStr + ": " + e.getMessage());
                out.println();
            }
        }

        decomp.closeProgram();
        out.close();
        println("Output: " + outDir + "/" + tag + "_thunks.txt");
    }
}
