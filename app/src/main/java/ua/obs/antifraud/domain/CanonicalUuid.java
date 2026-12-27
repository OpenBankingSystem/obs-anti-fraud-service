package ua.obs.antifraud.domain;

import java.util.UUID;

/** Canonical lowercase RFC 9562 identifiers of any version, for identifiers other services mint. */
public final class CanonicalUuid {
    private CanonicalUuid() { }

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
        if (id == null || id.variant() != 2) throw new InvalidValue(concept);
        return id;
    }
}
