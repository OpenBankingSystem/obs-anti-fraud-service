package ua.obs.antifraud.domain.security;

/** Changes to how a customer authenticates or is reached, reported by the services that own them. */
public enum SecurityEventType {
    /** A password was set or changed. */
    CREDENTIAL_SET(true),
    /** A new second factor was enrolled. */
    SECOND_FACTOR_ENROLLED(true),
    /** A contact phone or email changed. */
    CONTACT_CHANGED(true),
    /** The bank restored a blocked identity. */
    IDENTITY_UNBLOCKED(true),
    /** The bank blocked an identity. Recorded for context; not a takeover indicator. */
    IDENTITY_BLOCKED(false);

    private final boolean sensitive;

    SecurityEventType(boolean sensitive) {
        this.sensitive = sensitive;
    }

    /** Whether an attacker who took over the account would typically cause this change. */
    public boolean sensitive() {
        return sensitive;
    }
}
