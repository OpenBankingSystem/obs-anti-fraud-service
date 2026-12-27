package ua.obs.antifraud.infrastructure.identifiers;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * The secret that keys identifier fingerprints: base64, at least 32 bytes. It must stay stable: a new key
 * produces new fingerprints, so watchlist entries and beneficiary history would no longer match.
 */
@ConfigurationProperties("fraud.identifiers")
public record IdentifierProperties(String key) {
    @Override public String toString() {
        return "IdentifierProperties[key=REDACTED]";
    }
}
