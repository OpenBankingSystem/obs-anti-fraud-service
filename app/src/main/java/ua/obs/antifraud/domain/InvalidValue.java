package ua.obs.antifraud.domain;

/** A value breaks a domain invariant. The message names the concept, never the rejected input. */
public final class InvalidValue extends RuntimeException {
    public InvalidValue(String concept) {
        super("Invalid " + concept, null, false, false);
    }
}
