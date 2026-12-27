package ua.obs.antifraud.domain.counterparty;

/** The kinds of identifier a counterparty can be recognized by. */
public enum IdentifierKind {
    /** IBAN (checksum-validated) or another bank account number. */
    ACCOUNT,
    /** Ukrainian EDRPOU (8 digits), ID-card number (9) or RNOKPP (10). */
    TAX_ID,
    /** E.164 phone number. */
    PHONE,
    /** Payment card number (PAN); Luhn-validated, never stored. */
    CARD
}
