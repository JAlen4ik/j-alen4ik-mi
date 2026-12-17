// Bounded static function selection and Ghidra decompiler export.
// @category ATW
import com.google.gson.Gson;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.*;

public class ATWExport extends HeadlessScript {
    private static final List<String> INTEREST = Arrays.asList("writeprocessmemory", "createremotethread",
        "virtualallocex", "ptrace", "regsetvalue", "winhttpsendrequest", "internetconnect", "connect", "execve");

    private static final class Candidate {
        Function function;
        int score;
        List<String> reasons = new ArrayList<>();
        List<String> calls = new ArrayList<>();
        Candidate(Function f) { function = f; }
    }

    @Override
    public void run() throws Exception {
        List<Candidate> candidates = new ArrayList<>();
        FunctionIterator all = currentProgram.getFunctionManager().getFunctions(true);
        int inspected = 0;
        while (all.hasNext() && inspected < 3000 && !monitor.isCancelled()) {
            Function f = all.next();
            inspected++;
            if (f.isExternal() || f.isThunk()) continue;
            Candidate c = new Candidate(f);
            List<String> callees = new ArrayList<>();
            for (Function target : f.getCalledFunctions(monitor)) {
                Function resolved = target.isThunk() ? target.getThunkedFunction(true) : target;
                if (resolved == null) continue;
                String name = resolved.getName();
                callees.add(name);
                if (INTEREST.stream().anyMatch(s -> name.toLowerCase(Locale.ROOT).contains(s))) {
                    c.score += 8;
                    c.reasons.add("xref " + name);
                }
            }
            Collections.sort(callees);
            Collections.sort(c.reasons);
            c.calls.addAll(callees.subList(0, Math.min(16, callees.size())));
            if (currentProgram.getSymbolTable().isExternalEntryPoint(f.getEntryPoint()) ||
                Arrays.asList("entry", "main", "_start", "WinMain").contains(f.getName())) {
                c.score += 5;
                c.reasons.add("entry / main");
            }
            c.score += Math.min(3, callees.size());
            if (c.reasons.isEmpty()) c.reasons.add("direct callees: " + callees.size());
            candidates.add(c);
        }
        boolean capped = all.hasNext();
        candidates.sort(Comparator.<Candidate>comparingInt(c -> -c.score)
            .thenComparing(c -> c.function.getEntryPoint()));
        List<Map<String,Object>> items = new ArrayList<>();
        DecompInterface decompiler = new DecompInterface();
        try {
            if (!decompiler.openProgram(currentProgram)) throw new Exception("openProgram failed");
            for (Candidate c : candidates.subList(0, Math.min(6, candidates.size()))) {
                if (monitor.isCancelled()) break;
                Function f = c.function;
                Map<String,Object> item = new LinkedHashMap<>();
                item.put("address", f.getEntryPoint().toString());
                item.put("name", f.getName());
                item.put("calls", c.calls);
                item.put("rank_points", c.score);
                item.put("reasons", c.reasons);
                DecompileResults result = decompiler.decompileFunction(f, 8, monitor);
                String code = result.decompileCompleted() && result.getDecompiledFunction() != null
                    ? result.getDecompiledFunction().getC() : "";
                item.put("pseudocode", code.substring(0, Math.min(1800, code.length())));
                item.put("truncated", code.length() > 1800);
                item.put("error", result.getErrorMessage());
                items.add(item);
            }
        } finally { decompiler.dispose(); }
        Map<String,Object> out = new LinkedHashMap<>();
        out.put("functions_seen", inspected);
        out.put("inventory_capped", capped);
        out.put("analysis_timed_out", analysisTimeoutOccurred());
        out.put("functions", items);
        Files.write(Paths.get(getScriptArgs()[0]), new Gson().toJson(out).getBytes(StandardCharsets.UTF_8));
    }
}
