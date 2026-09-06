package dev.vaultshield.runtime;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public final class ThreatReport {
    public static final int DEBUGGER = 1;
    public static final int NATIVE_TRACER = 1 << 1;
    public static final int SUSPICIOUS_PROCESS_MAP = 1 << 2;

    private final int flags;

    ThreatReport(int flags) {
        this.flags = flags;
    }

    public int flags() {
        return flags;
    }

    public boolean hasThreats() {
        return flags != 0;
    }

    public boolean has(int signal) {
        return (flags & signal) != 0;
    }

    public List<String> signals() {
        List<String> result = new ArrayList<>(3);
        if (has(DEBUGGER)) result.add("debugger");
        if (has(NATIVE_TRACER)) result.add("native-tracer");
        if (has(SUSPICIOUS_PROCESS_MAP)) result.add("suspicious-process-map");
        return Collections.unmodifiableList(result);
    }

    @Override
    public String toString() {
        return "ThreatReport" + signals();
    }
}
