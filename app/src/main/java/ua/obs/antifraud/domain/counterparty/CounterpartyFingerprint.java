package ua.obs.antifraud.domain.counterparty;

import java.security.MessageDigest;
import java.util.Arrays;
import ua.obs.antifraud.domain.InvalidValue;

/** A keyed fingerprint of a counterparty identifier, with its masked hint for people. Equal identifiers, equal fingerprints. */
public record CounterpartyFingerprint(IdentifierKind kind, byte[] digest, String hint) {
    public CounterpartyFingerprint {
        if (kind == null || digest == null || digest.length != 32 || hint == null || hint.isBlank() || hint.length() > 32) {
            throw new InvalidValue("counterparty fingerprint");
        }
        digest = digest.clone();
    }

    @Override public byte[] digest() {
        return digest.clone();
    }

    @Override public boolean equals(Object other) {
        return other instanceof CounterpartyFingerprint fingerprint && kind == fingerprint.kind
                && MessageDigest.isEqual(digest, fingerprint.digest);
    }

    @Override public int hashCode() {
        return 31 * kind.hashCode() + Arrays.hashCode(digest);
    }

    @Override public String toString() {
        return "CounterpartyFingerprint[" + kind + " " + hint + "]";
    }
}
