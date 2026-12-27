package ua.obs.antifraud.domain.counterparty;

/** Turns identifiers into keyed fingerprints; without the key, fingerprints cannot be reversed by enumeration. */
public interface IdentifierFingerprints {
    CounterpartyFingerprint of(CounterpartyIdentifier identifier);
}
