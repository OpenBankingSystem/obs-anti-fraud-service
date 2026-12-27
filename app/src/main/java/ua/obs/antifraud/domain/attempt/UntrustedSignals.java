package ua.obs.antifraud.domain.attempt;

import ua.obs.antifraud.domain.BoundedText;

/**
 * Client-reported device signals. Anyone can forge them, so they bind idempotency and may only ever raise
 * risk; no rule may use them to lower a decision. They are never persisted or logged.
 */
public record UntrustedSignals(String deviceReference, String userAgent) {
    public UntrustedSignals {
        deviceReference = BoundedText.optional(deviceReference, 256, "device reference");
        userAgent = BoundedText.optional(userAgent, 1024, "user agent");
    }

    @Override public String toString() {
        return "UntrustedSignals[redacted]";
    }
}
