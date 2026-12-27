package ua.obs.antifraud.domain.payment;

import ua.obs.antifraud.domain.InvalidValue;

/**
 * What the client's earlier payments say about this one. Only payments that actually left (allowed, or
 * released by an analyst) count as history; held, denied and rejected ones never make a beneficiary known.
 *
 * @param beneficiaryKnown         the client has paid this beneficiary account before (true when there is no account)
 * @param priorPaymentsInCurrency  cleared payments in this currency within the lookback
 * @param largestPaymentInCurrency largest of those, in minor units (0 when none)
 * @param newBeneficiaries         distinct new beneficiaries first paid recently, including this one if new
 */
public record PaymentHistory(boolean beneficiaryKnown, int priorPaymentsInCurrency, long largestPaymentInCurrency, int newBeneficiaries) {
    public PaymentHistory {
        if (priorPaymentsInCurrency < 0 || largestPaymentInCurrency < 0 || newBeneficiaries < 0 || (!beneficiaryKnown && newBeneficiaries < 1)) {
            throw new InvalidValue("payment history");
        }
    }
}
