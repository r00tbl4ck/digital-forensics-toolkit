// Exports functions and decompiled C from the current program as JSON lines.
// Arguments: <out.jsonl> <max_functions> <timeout_seconds_per_function> [comma-separated entry addresses]
// Used by dft.re.ghidra; read-only with respect to the analysed sample.
//@category DFT

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

import java.io.BufferedWriter;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;

public class DftExport extends GhidraScript {

    private static String esc(String s) {
        if (s == null) return "null";
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        return b.append('"').toString();
    }

    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        String out = a[0];
        int limit = Integer.parseInt(a[1]);
        int timeout = Integer.parseInt(a[2]);
        Set<Long> only = new HashSet<>();
        if (a.length > 3 && !a[3].isEmpty()) {
            for (String s : a[3].split(",")) only.add(Long.parseUnsignedLong(s.replace("0x", ""), 16));
        }
        DecompInterface di = new DecompInterface();
        di.setOptions(new DecompileOptions());
        di.toggleCCode(true);
        di.toggleSyntaxTree(false);
        if (!di.openProgram(currentProgram)) {
            throw new Exception("decompiler failed to open program: " + di.getLastMessage());
        }
        int done = 0;
        try (BufferedWriter w = new BufferedWriter(new OutputStreamWriter(new FileOutputStream(out), StandardCharsets.UTF_8))) {
            w.write("{\"program\":" + esc(currentProgram.getName()) + ",\"language\":" + esc(currentProgram.getLanguageID().toString())
                    + ",\"compiler\":" + esc(currentProgram.getCompilerSpec().getCompilerSpecID().toString())
                    + ",\"image_base\":" + currentProgram.getImageBase().getOffset()
                    + ",\"function_count\":" + currentProgram.getFunctionManager().getFunctionCount() + "}\n");
            FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
            while (it.hasNext() && !monitor.isCancelled()) {
                Function f = it.next();
                Address ep = f.getEntryPoint();
                long off = ep.getOffset();
                if (!only.isEmpty() && !only.contains(off)) continue;
                boolean decompile = (only.isEmpty() ? done < limit : true) && !f.isThunk() && !f.isExternal();
                String c = null, err = null;
                if (decompile) {
                    DecompileResults r = di.decompileFunction(f, timeout, monitor);
                    if (r != null && r.decompileCompleted() && r.getDecompiledFunction() != null) {
                        c = r.getDecompiledFunction().getC();
                    } else {
                        err = r == null ? "no result" : r.getErrorMessage();
                    }
                    done++;
                }
                StringBuilder calls = new StringBuilder("[");
                boolean first = true;
                for (Function callee : f.getCalledFunctions(monitor)) {
                    if (!first) calls.append(',');
                    calls.append(esc(callee.getName(true)));
                    first = false;
                }
                calls.append(']');
                w.write("{\"entry\":" + off + ",\"name\":" + esc(f.getName(true)) + ",\"signature\":" + esc(f.getPrototypeString(false, false))
                        + ",\"size\":" + f.getBody().getNumAddresses() + ",\"thunk\":" + f.isThunk() + ",\"external\":" + f.isExternal()
                        + ",\"calls\":" + calls + ",\"decompiled\":" + decompile + ",\"c\":" + esc(c) + ",\"error\":" + esc(err) + "}\n");
            }
        } finally {
            di.dispose();
        }
    }
}
