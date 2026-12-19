// Export every initialized memory block exactly as Ghidra sees it after
// full auto-analysis, including its own chained-pointer fixup (confirmed
// Nov 2026: 1018 pointers fixed on import for the SPTM target binary, via
// a __TEXT,__chain_starts section -- kernel-style chained fixups, not the
// userland LC_DYLD_CHAINED_FIXUPS load command this project's manual
// Mach-O parser had checked for and correctly found absent). This is the
// binary's complete, correct, de-chained memory image -- loading this via
// scripts/core/ghidra_memory_loader.py instead of unicorn_fuzz.py's
// hand-rolled segment parser gets every such pointer right, not just the
// ones a reactive hook happens to catch faulting.
//
// Run via scripts/sptm/export_ghidra_memory.ps1, which wraps the
// necessary analyzeHeadless invocation.
//
// Output format: for each loaded, initialized memory block, one file
// named "<hex start addr>.bin" containing its raw bytes, plus a single
// manifest.txt listing "<start addr hex> <size hex> <block name>" per
// line so ghidra_memory_loader.py knows where each dump goes in the
// address space.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileWriter;

public class ExportFixedMemory extends GhidraScript {
    @Override
    public void run() throws Exception {
        String outDir = getScriptArgs().length > 0 ? getScriptArgs()[0] : ".";
        File dir = new File(outDir);
        dir.mkdirs();

        Memory mem = currentProgram.getMemory();
        FileWriter manifest = new FileWriter(new File(dir, "manifest.txt"));

        for (MemoryBlock block : mem.getBlocks()) {
            if (!block.isInitialized()) {
                println("SKIP (uninitialized): " + block.getName() + " @ " + block.getStart());
                continue;
            }
            long start = block.getStart().getOffset();
            long size = block.getSize();
            byte[] data = new byte[(int) size];
            block.getBytes(block.getStart(), data);

            String fname = Long.toHexString(start) + ".bin";
            try (FileOutputStream fos = new FileOutputStream(new File(dir, fname))) {
                fos.write(data);
            }
            manifest.write(Long.toHexString(start) + " " + Long.toHexString(size) + " " + block.getName() + "\n");
            println("DUMPED: " + block.getName() + " @ 0x" + Long.toHexString(start) +
                    " size=0x" + Long.toHexString(size) + " -> " + fname);
        }
        manifest.close();
        println("DONE");
    }
}
