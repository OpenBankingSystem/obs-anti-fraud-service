package ua.obs.antifraud.domain.payment;

import java.util.regex.Pattern;
import ua.obs.antifraud.domain.InvalidValue;

/** An amount in currency minor units. Amounts are only ever compared within one currency. */
public record Money(long amountMinor, String currency) {
    private static final Pattern CURRENCY = Pattern.compile("[A-Z0-9]{3}");

    public Money {
        if (amountMinor <= 0 || currency == null || !CURRENCY.matcher(currency).matches()) throw new InvalidValue("amount");
    }
}
