package ua.obs.antifraud.domain;

/** Every string crossing the boundary is bounded and free of control characters. */
public final class BoundedText {
    private BoundedText() { }

    public static String required(String value, int maxLength, String concept) {
        if (value == null || value.isBlank()) throw new InvalidValue(concept);
        return optional(value, maxLength, concept);
    }

    public static String optional(String value, int maxLength, String concept) {
        if (value == null) return "";
        if (value.length() > maxLength || value.chars().anyMatch(Character::isISOControl)) throw new InvalidValue(concept);
        return value;
    }
}
