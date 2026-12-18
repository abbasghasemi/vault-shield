package dev.vaultshield.runtime;

/** Runtime response to heuristic debugger/hook signals. Signer mismatch always blocks reveal. */
public enum SecurityPolicy {
    /** Return the report and let the app/backend make a risk-based decision. */
    REPORT_ONLY,
    /** Enforce signal checks at initialization and reveal for the lifetime of the process. */
    FAIL_CLOSED
}
