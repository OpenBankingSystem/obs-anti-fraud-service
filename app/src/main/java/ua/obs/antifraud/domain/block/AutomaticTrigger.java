package ua.obs.antifraud.domain.block;

/** Why the service placed a block on its own. Operators review and lift automatic blocks like any other. */
public enum AutomaticTrigger {
    /** Repeated correct passwords followed by failed second factors: the password is likely compromised. */
    SECOND_FACTOR_FAILURES,
    /** An analyst confirmed fraud on a payment: its beneficiary is watchlisted. */
    CONFIRMED_FRAUD,
    /** A customer's contact phone was changed to a watchlisted number. */
    WATCHLISTED_CONTACT
}
