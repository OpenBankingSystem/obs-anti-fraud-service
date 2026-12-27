package ua.obs.antifraud.domain.payment;

import java.time.Instant;
import ua.obs.antifraud.domain.counterparty.CounterpartyFingerprint;

/** {@code beneficiary} is {@code null} for payments without a beneficiary account. */
public record PaymentHistoryQuery(ClientId client, CounterpartyFingerprint beneficiary, String currency, Instant lookbackSince,
        Instant fanOutSince) { }
