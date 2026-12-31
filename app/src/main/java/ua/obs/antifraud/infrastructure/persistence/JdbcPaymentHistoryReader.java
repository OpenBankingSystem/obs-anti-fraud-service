package ua.obs.antifraud.infrastructure.persistence;

import static ua.obs.antifraud.infrastructure.persistence.Rows.utc;

import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import ua.obs.antifraud.domain.payment.Money;
import ua.obs.antifraud.domain.payment.PaymentHistory;
import ua.obs.antifraud.domain.payment.PaymentHistoryQuery;
import ua.obs.antifraud.domain.payment.PaymentHistoryReader;

/** Reads history from the assessment log itself; "cleared" means allowed, or released after review. */
@Repository
class JdbcPaymentHistoryReader implements PaymentHistoryReader {
    /** Enough to know what is normal for a client; bounds the scan for very active clients. */
    private static final int HISTORY_SCAN_LIMIT = 10_000;
    private final JdbcClient jdbc;

    JdbcPaymentHistoryReader(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override public PaymentHistory history(PaymentHistoryQuery query) {
        var lookback = utc(query.lookbackSince());
        boolean known = query.beneficiary() == null || jdbc.sql("""
                SELECT EXISTS (SELECT 1 FROM anti_fraud.payment_assessments
                                WHERE client_id = :client AND beneficiary_account_fingerprint = :beneficiary
                                  AND (decision = 'ALLOW' OR review_outcome = 'RELEASE') AND assessed_at > :since)
                """).param("client", query.client().value()).param("beneficiary", query.beneficiary().digest()).param("since", lookback)
                .query(Boolean.class).single();
        var amounts = jdbc.sql("""
                SELECT count(*), COALESCE(max(amount_minor), 0) FROM (
                    SELECT amount_minor FROM anti_fraud.payment_assessments
                     WHERE client_id = :client AND currency IN (:currencies) AND (decision = 'ALLOW' OR review_outcome = 'RELEASE')
                       AND assessed_at > :since
                     ORDER BY assessed_at DESC LIMIT :limit) recent
                """).param("client", query.client().value()).param("currencies", Money.codes(query.currency())).param("since", lookback)
                .param("limit", HISTORY_SCAN_LIMIT).query((rs, row) -> new long[] {rs.getLong(1), rs.getLong(2)}).single();
        int newBeneficiaries = 0;
        if (!known) {
            // Every attempt counts here, held or denied too: trying to pay many new accounts is the signal.
            newBeneficiaries = 1 + jdbc.sql("""
                    SELECT count(DISTINCT beneficiary_account_fingerprint) FROM anti_fraud.payment_assessments
                     WHERE client_id = :client AND beneficiary_new AND assessed_at > :since AND beneficiary_account_fingerprint <> :beneficiary
                    """).param("client", query.client().value()).param("since", utc(query.fanOutSince()))
                    .param("beneficiary", query.beneficiary().digest()).query(Integer.class).single();
        }
        return new PaymentHistory(known, (int)amounts[0], amounts[1], newBeneficiaries);
    }
}
