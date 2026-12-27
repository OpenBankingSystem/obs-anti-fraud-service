package ua.obs.antifraud.domain;

import java.util.UUID;

/** Identifiers are canonical lowercase UUIDv7 (RFC 9562), so they sort by creation time. */
public final class Uuid7 {
    private Uuid7() { }

    public static UUID parse(String value, String concept) {
        BoundedText.required(value, 36, concept);
        UUID id;
        try {
            id = UUID.fromString(value);
        } catch (IllegalArgumentException ex) {
            throw new InvalidValue(concept);
        }
        if (!id.toString().equals(value)) throw new InvalidValue(concept);
        return require(id, concept);
    }

    public static UUID require(UUID id, String concept) {
        if (id == null || id.version() != 7 || id.variant() != 2) throw new InvalidValue(concept);
        return id;
    }
}
