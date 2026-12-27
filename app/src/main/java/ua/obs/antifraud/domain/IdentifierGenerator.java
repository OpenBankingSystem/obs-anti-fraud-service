package ua.obs.antifraud.domain;

import java.util.UUID;

/** Mints time-ordered UUIDv7 identifiers for new aggregates. */
public interface IdentifierGenerator {
    UUID next();
}
