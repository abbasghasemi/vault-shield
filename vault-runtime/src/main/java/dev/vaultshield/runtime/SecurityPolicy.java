package dev.vaultshield.runtime;

/** Runtime response to heuristic debugger/hook signals. Signer mismatch always blocks reveal. */
public enum SecurityPolicy {
    /** Return the report and let the app/backend make a risk-based decision. */
    REPORT_ONLY,
    /** Throw during initialization when any environmental threat signal is present. */
    FAIL_CLOSED
}
