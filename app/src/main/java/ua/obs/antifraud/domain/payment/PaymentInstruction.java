package ua.obs.antifraud.domain.payment;

import java.time.Duration;
import java.time.Instant;
import java.util.regex.Pattern;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.counterparty.CounterpartyIdentifier;
import ua.obs.antifraud.domain.counterparty.IdentifierKind;

/**
 * A signed payment about to leave the bank, as described by the payment service. The beneficiary account and
 * tax identifier are optional (own-account transfers have neither) and are only ever fingerprinted.
 */
public record PaymentInstruction(ClientId client, UserId submitter, PaymentId payment, long revision, String contentHash,
        Instant requestedAt, Money amount, String paymentType, CounterpartyIdentifier beneficiaryAccount,
        CounterpartyIdentifier beneficiaryTaxId) {
    static final Duration MAX_AGE = Duration.ofSeconds(60);
    static final Duration MAX_CLOCK_SKEW = Duration.ofSeconds(5);
    private static final Pattern CONTENT_HASH = Pattern.compile("[0-9a-f]{64}");
    private static final Pattern TYPE = Pattern.compile("[A-Z][A-Z0-9_]{0,31}");

    public PaymentInstruction {
        if (client == null || submitter == null || payment == null || revision < 1 || !validContentHash(contentHash) || requestedAt == null || amount == null || paymentType == null
                || !TYPE.matcher(paymentType).matches()
                || (beneficiaryAccount != null && beneficiaryAccount.kind() != IdentifierKind.ACCOUNT)
                || (beneficiaryTaxId != null && beneficiaryTaxId.kind() != IdentifierKind.TAX_ID)) {
            throw new InvalidValue("payment instruction");
        }
    }

    static boolean validContentHash(String value) {
        return value != null && CONTENT_HASH.matcher(value).matches();
    }

    public boolean isFreshAt(Instant now) {
        return !requestedAt.isBefore(now.minus(MAX_AGE)) && !requestedAt.isAfter(now.plus(MAX_CLOCK_SKEW));
    }
}
