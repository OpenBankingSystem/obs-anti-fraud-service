package ua.obs.antifraud.domain.counterparty;

import java.math.BigInteger;
import java.util.Locale;
import java.util.regex.Pattern;
import ua.obs.antifraud.domain.InvalidValue;

/**
 * A normalized identifier of a person or company on the other side of a transaction. It exists only in
 * memory: the service stores and compares its keyed fingerprint and shows only its masked {@link #hint()}.
 * <p>
 * {@code strict} parsing is for operator watchlists, where a typo would silently never match: it also
 * verifies IBAN, EDRPOU and RNOKPP check digits. Assessment input is parsed for format only, because rejecting a payment for a
 * malformed number is the payment service's validation, not a risk decision.
 */
public final class CounterpartyIdentifier {
    private static final Pattern IBAN = Pattern.compile("[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}");
    private static final Pattern ACCOUNT = Pattern.compile("[A-Z0-9]{5,34}");
    private static final Pattern TAX_ID = Pattern.compile("[0-9]{8,10}");
    private static final Pattern E164 = Pattern.compile("\\+[1-9][0-9]{6,14}");
    private static final Pattern CARD = Pattern.compile("[0-9]{13,19}");
    private static final int[] RNOKPP_WEIGHTS = {-1, 5, 7, 9, 4, 6, 10, 5, 7};

    private final IdentifierKind kind;
    private final String normalized;

    private CounterpartyIdentifier(IdentifierKind kind, String normalized) {
        this.kind = kind;
        this.normalized = normalized;
    }

    public static CounterpartyIdentifier parse(IdentifierKind kind, String value, boolean strict) {
        if (kind == null || value == null || value.length() > 64) throw new InvalidValue("counterparty identifier");
        return switch (kind) {
            case ACCOUNT -> account(value, strict);
            case TAX_ID -> taxId(value, strict);
            case PHONE -> phone(value);
            case CARD -> card(value);
        };
    }

    private static CounterpartyIdentifier account(String value, boolean strict) {
        String text = value.replace(" ", "").toUpperCase(Locale.ROOT);
        if (strict && IBAN.matcher(text).matches()) {
            String rearranged = text.substring(4) + text.substring(0, 4);
            var digits = new StringBuilder();
            for (char c : rearranged.toCharArray()) digits.append(Character.isDigit(c) ? String.valueOf(c) : String.valueOf(c - 'A' + 10));
            if (new BigInteger(digits.toString()).mod(BigInteger.valueOf(97)).intValue() != 1) throw new InvalidValue("account");
        } else if (!ACCOUNT.matcher(text).matches()) {
            throw new InvalidValue("account");
        }
        return new CounterpartyIdentifier(IdentifierKind.ACCOUNT, text);
    }

    private static CounterpartyIdentifier taxId(String value, boolean strict) {
        String text = value.strip();
        if (!TAX_ID.matcher(text).matches()) throw new InvalidValue("tax identifier");
        if (strict && ((text.length() == 8 && !validEdrpou(text)) || (text.length() == 10 && !validRnokpp(text)))) {
            throw new InvalidValue("tax identifier");
        }
        return new CounterpartyIdentifier(IdentifierKind.TAX_ID, text);
    }

    /** Accepts E.164 or Ukrainian national format; separators are ignored. */
    private static CounterpartyIdentifier phone(String value) {
        String text = value.replaceAll("[\\s().-]", "");
        if (text.matches("0[0-9]{9}")) text = "+38" + text;
        else if (text.matches("380[0-9]{9}")) text = "+" + text;
        if (!E164.matcher(text).matches()) throw new InvalidValue("phone");
        return new CounterpartyIdentifier(IdentifierKind.PHONE, text);
    }

    private static CounterpartyIdentifier card(String value) {
        String text = value.replaceAll("[\\s-]", "");
        if (!CARD.matcher(text).matches() || !luhn(text)) throw new InvalidValue("card");
        return new CounterpartyIdentifier(IdentifierKind.CARD, text);
    }

    /** EDRPOU check digit: weights 1..7, or 7,1..6 for codes between 30000000 and 60000000; retried with +2 on 10. */
    static boolean validEdrpou(String code) {
        long number = Long.parseLong(code);
        int shift = number >= 30_000_000L && number <= 60_000_000L ? 6 : 0;
        int remainder = edrpouRemainder(code, shift, 0);
        if (remainder == 10) remainder = edrpouRemainder(code, shift, 2) % 10;
        return remainder == code.charAt(7) - '0';
    }

    private static int edrpouRemainder(String code, int shift, int increment) {
        int sum = 0;
        for (int i = 0; i < 7; i++) sum += (code.charAt(i) - '0') * (((i + shift) % 7) + 1 + increment);
        return sum % 11;
    }

    /** RNOKPP check digit: weighted sum of the first nine digits, mod 11, mod 10. */
    static boolean validRnokpp(String code) {
        int sum = 0;
        for (int i = 0; i < 9; i++) sum += (code.charAt(i) - '0') * RNOKPP_WEIGHTS[i];
        return Math.floorMod(sum, 11) % 10 == code.charAt(9) - '0';
    }

    private static boolean luhn(String digits) {
        int sum = 0;
        for (int i = 0; i < digits.length(); i++) {
            int digit = digits.charAt(digits.length() - 1 - i) - '0';
            if (i % 2 == 1) digit = digit * 2 > 9 ? digit * 2 - 9 : digit * 2;
            sum += digit;
        }
        return sum % 10 == 0;
    }

    public IdentifierKind kind() {
        return kind;
    }

    /** The canonical text that is fingerprinted. Never log or persist it. */
    public String canonical() {
        return kind.name() + ":" + normalized;
    }

    /** Enough for an operator to recognize the identifier, never enough to reconstruct it. */
    public String hint() {
        String last = normalized.substring(normalized.length() - 4);
        return switch (kind) {
            case ACCOUNT -> normalized.substring(0, 2) + "…" + last;
            case TAX_ID -> "…" + normalized.substring(normalized.length() - 3);
            case PHONE -> normalized.substring(0, Math.min(4, normalized.length() - 4)) + "…" + last;
            case CARD -> "…" + last;
        };
    }

    @Override public String toString() {
        return "CounterpartyIdentifier[" + kind + " " + hint() + "]";
    }
}
