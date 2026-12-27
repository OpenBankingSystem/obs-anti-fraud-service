package ua.obs.antifraud.domain.payment;

public interface PaymentHistoryReader {
    /** Callers hold the client lock, so the result reflects every assessment committed for the client. */
    PaymentHistory history(PaymentHistoryQuery query);
}
