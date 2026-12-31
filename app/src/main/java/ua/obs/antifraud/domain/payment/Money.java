package ua.obs.antifraud.domain.payment;

import java.util.Currency;
import java.util.List;
import java.util.regex.Pattern;
import ua.obs.antifraud.domain.InvalidValue;

/** An amount in currency minor units. Amounts are only ever compared within one currency. */
public record Money(long amountMinor, String currency) {
    private static final Pattern CURRENCY = Pattern.compile("[A-Z0-9]{3}");

    public Money {
        if (amountMinor <= 0 || currency == null || !CURRENCY.matcher(currency).matches()) throw new InvalidValue("amount");
    }

    /** New requests must use alphabetic codes. Assessments stored earlier may hold a numeric one, which their fingerprint covers. */
    public static Money requested(long amountMinor, String currency) {
        try {
            if (Currency.getInstance(currency).getDefaultFractionDigits() < 0) throw new InvalidValue("currency");
        } catch (IllegalArgumentException | NullPointerException unknown) { throw new InvalidValue("currency"); }
        return new Money(amountMinor, currency);
    }

    /** The alphabetic code and the numeric one that older assessments may hold: they are one payment history. */
    public static List<String> codes(String currency) {
        try { return List.of(currency, Currency.getInstance(currency).getNumericCodeAsString()); }
        catch (IllegalArgumentException numeric) { return List.of(currency); }
    }

    /** True when the amounts are equal and only the notation of the currency differs. */
    boolean sameAs(Money other) {
        return amountMinor == other.amountMinor && codes(other.currency).contains(currency);
    }
}
