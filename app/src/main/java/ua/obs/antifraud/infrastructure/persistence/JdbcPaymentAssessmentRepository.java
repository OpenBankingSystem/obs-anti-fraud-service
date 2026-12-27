package ua.obs.antifraud.infrastructure.persistence;

import static ua.obs.antifraud.infrastructure.persistence.Rows.instant;
import static ua.obs.antifraud.infrastructure.persistence.Rows.utc;
import static ua.obs.antifraud.infrastructure.persistence.Rows.uuid;

import java.sql.Array;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.RequestFingerprint;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.block.Actor;
import ua.obs.antifraud.domain.block.BlockId;
import ua.obs.antifraud.domain.block.CaseReference;
import ua.obs.antifraud.domain.block.EmployeeId;
import ua.obs.antifraud.domain.counterparty.CounterpartyFingerprint;
import ua.obs.antifraud.domain.counterparty.IdentifierKind;
import ua.obs.antifraud.domain.payment.ClientId;
import ua.obs.antifraud.domain.payment.Money;
import ua.obs.antifraud.domain.payment.PaymentAssessment;
import ua.obs.antifraud.domain.payment.PaymentAssessmentId;
import ua.obs.antifraud.domain.payment.PaymentAssessmentRepository;
import ua.obs.antifraud.domain.payment.PaymentDecision;
import ua.obs.antifraud.domain.payment.PaymentId;
import ua.obs.antifraud.domain.payment.PaymentReason;
import ua.obs.antifraud.domain.payment.PaymentSignal;
import ua.obs.antifraud.domain.payment.PaymentSignalCode;
import ua.obs.antifraud.domain.payment.PaymentVerdict;
import ua.obs.antifraud.domain.payment.ReviewPage;
import ua.obs.antifraud.domain.payment.ReviewQuery;
import ua.obs.antifraud.domain.policy.PolicyRevision;
import ua.obs.antifraud.domain.review.AssessmentLabel;
import ua.obs.antifraud.domain.review.ReviewOutcome;
import ua.obs.antifraud.domain.review.ReviewResolution;

@Repository
class JdbcPaymentAssessmentRepository implements PaymentAssessmentRepository {
    private static final String COLUMNS = """
            assessment_id, caller, idempotency_key, payload_hash, client_id, submitter_id, payment_id, payment_revision, amount_minor, currency,
            payment_type, beneficiary_account_fingerprint, beneficiary_account_hint, beneficiary_tax_id_fingerprint, beneficiary_tax_id_hint,
            beneficiary_new, assessed_at, decision, reason_code, signals, shadow_decision, shadow_signals, policy_revision, applied_blocks,
            review_deadline, review_outcome, review_label, reviewed_by_workload, reviewed_by_employee, review_case_reference, reviewed_at
            """;
    private final JdbcClient jdbc;

    JdbcPaymentAssessmentRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override public Optional<PaymentAssessment> findByIdempotencyKey(WorkloadIdentity caller, IdempotencyKey key) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM anti_fraud.payment_assessments WHERE caller = :caller AND idempotency_key = :key")
                .param("caller", caller.uri()).param("key", key.value()).query((rs, row) -> assessment(rs)).optional();
    }

    @Override public Optional<PaymentAssessment> findById(PaymentAssessmentId id) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM anti_fraud.payment_assessments WHERE assessment_id = :id")
                .param("id", id.value()).query((rs, row) -> assessment(rs)).optional();
    }

    @Override public List<PaymentAssessment> forPayment(WorkloadIdentity caller, ClientId client, PaymentId payment) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM anti_fraud.payment_assessments WHERE caller = :caller AND payment_id = :payment AND client_id = :client")
                .param("caller", caller.uri()).param("payment", payment.value()).param("client", client.value())
                .query((rs, row) -> assessment(rs)).list();
    }

    @Override public Optional<PaymentAssessment> lockById(PaymentAssessmentId id) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM anti_fraud.payment_assessments WHERE assessment_id = :id FOR UPDATE")
                .param("id", id.value()).query((rs, row) -> assessment(rs)).optional();
    }

    @Override public boolean existsForRevision(WorkloadIdentity caller, PaymentId payment, long revision) {
        return jdbc.sql("""
                SELECT EXISTS (SELECT 1 FROM anti_fraud.payment_assessments
                                WHERE caller = :caller AND payment_id = :payment AND payment_revision = :revision)
                """).param("caller", caller.uri()).param("payment", payment.value()).param("revision", revision).query(Boolean.class).single();
    }

    @Override public void add(PaymentAssessment assessment) {
        var verdict = assessment.verdict();
        var account = assessment.beneficiaryAccount();
        var taxId = assessment.beneficiaryTaxId();
        jdbc.sql("""
                INSERT INTO anti_fraud.payment_assessments
                    (assessment_id, caller, idempotency_key, payload_hash, client_id, submitter_id, payment_id, payment_revision, amount_minor,
                     currency, payment_type, beneficiary_account_fingerprint, beneficiary_account_hint, beneficiary_tax_id_fingerprint,
                     beneficiary_tax_id_hint, beneficiary_new, assessed_at, decision, reason_code, signals, shadow_decision, shadow_signals,
                     policy_revision, applied_blocks, review_deadline)
                VALUES (:id, :caller, :key, :payload, :client, :submitter, :payment, :revision, :amount, :currency, :type, :account, :accountHint,
                        :taxId, :taxIdHint, :new, :assessed, :decision, :reason, string_to_array(:signals, ','), :shadowDecision,
                        string_to_array(:shadowSignals, ','), :policy, CAST(string_to_array(:blocks, ',') AS uuid[]), :deadline)
                """).param("id", assessment.id().value()).param("caller", assessment.caller().uri())
                .param("key", assessment.idempotencyKey().value()).param("payload", assessment.fingerprint().digest())
                .param("client", assessment.client().value()).param("submitter", assessment.submitter().value())
                .param("payment", assessment.payment().value()).param("revision", assessment.revision())
                .param("amount", assessment.amount().amountMinor()).param("currency", assessment.amount().currency())
                .param("type", assessment.paymentType())
                .param("account", account.map(CounterpartyFingerprint::digest).orElse(null), Types.BINARY)
                .param("accountHint", account.map(CounterpartyFingerprint::hint).orElse(null), Types.VARCHAR)
                .param("taxId", taxId.map(CounterpartyFingerprint::digest).orElse(null), Types.BINARY)
                .param("taxIdHint", taxId.map(CounterpartyFingerprint::hint).orElse(null), Types.VARCHAR)
                .param("new", assessment.beneficiaryNew()).param("assessed", utc(assessment.assessedAt()))
                .param("decision", verdict.decision().name()).param("reason", verdict.reason().name())
                .param("signals", text(verdict.signals())).param("shadowDecision", verdict.shadow().map(Enum::name).orElse(null), Types.VARCHAR)
                .param("shadowSignals", text(verdict.shadowSignals())).param("policy", assessment.policyRevision().value())
                .param("blocks", Rows.joined(assessment.appliedBlocks(), BlockId::toString))
                .param("deadline", utc(assessment.reviewDeadline().orElse(null)), Types.TIMESTAMP_WITH_TIMEZONE)
                .update();
    }

    @Override public void recordResolution(PaymentAssessment assessment) {
        var review = assessment.resolution().orElseThrow();
        // Written once: a resolved review is never overwritten.
        int updated = jdbc.sql("""
                UPDATE anti_fraud.payment_assessments
                   SET review_outcome = :outcome, review_label = :label, reviewed_by_workload = :workload, reviewed_by_employee = :employee,
                       review_case_reference = :case, reviewed_at = :at
                 WHERE assessment_id = :id AND review_outcome IS NULL
                """).param("outcome", review.outcome().name()).param("label", review.label().name())
                .param("workload", review.actor().workload().uri()).param("employee", review.actor().employee().value())
                .param("case", review.caseReference().value()).param("at", utc(review.at())).param("id", assessment.id().value()).update();
        if (updated != 1) throw new IllegalStateException("Review resolution was not recorded");
    }

    @Override public ReviewPage reviews(ReviewQuery query, Instant now) {
        var conditions = new ArrayList<>(List.of("decision = 'HOLD'"));
        if (!query.includeClosed()) conditions.add("review_outcome IS NULL AND review_deadline > :now");
        if (query.after() != null) conditions.add("assessment_id > :after");
        var sql = jdbc.sql("SELECT " + COLUMNS + " FROM anti_fraud.payment_assessments WHERE " + String.join(" AND ", conditions)
                + " ORDER BY assessment_id LIMIT :limit").param("limit", query.pageSize() + 1);
        if (!query.includeClosed()) sql = sql.param("now", utc(now));
        if (query.after() != null) sql = sql.param("after", query.after().value());
        var found = sql.query((rs, row) -> assessment(rs)).list();
        if (found.size() <= query.pageSize()) return new ReviewPage(found, Optional.empty());
        var page = found.subList(0, query.pageSize());
        return new ReviewPage(page, Optional.of(page.getLast().id()));
    }

    private static PaymentAssessment assessment(ResultSet rs) throws SQLException {
        String shadowDecision = rs.getString("shadow_decision");
        var verdict = new PaymentVerdict(PaymentDecision.valueOf(rs.getString("decision")), PaymentReason.valueOf(rs.getString("reason_code")),
                signals(rs.getArray("signals")), signals(rs.getArray("shadow_signals")),
                shadowDecision == null ? null : PaymentDecision.valueOf(shadowDecision));
        String outcome = rs.getString("review_outcome");
        var resolution = outcome == null ? null : new ReviewResolution(new Actor(new WorkloadIdentity(rs.getString("reviewed_by_workload")),
                new EmployeeId(uuid(rs, "reviewed_by_employee"))), ReviewOutcome.valueOf(outcome), AssessmentLabel.valueOf(rs.getString("review_label")),
                new CaseReference(rs.getString("review_case_reference")), instant(rs, "reviewed_at"));
        return PaymentAssessment.restore(new PaymentAssessmentId(uuid(rs, "assessment_id")), new WorkloadIdentity(rs.getString("caller")),
                new IdempotencyKey(rs.getString("idempotency_key")), new RequestFingerprint(rs.getBytes("payload_hash")),
                new ClientId(uuid(rs, "client_id")), new UserId(uuid(rs, "submitter_id")), new PaymentId(uuid(rs, "payment_id")),
                rs.getLong("payment_revision"), new Money(rs.getLong("amount_minor"), rs.getString("currency")), rs.getString("payment_type"),
                Rows.fingerprint(rs, IdentifierKind.ACCOUNT, "beneficiary_account_fingerprint", "beneficiary_account_hint"),
                Rows.fingerprint(rs, IdentifierKind.TAX_ID, "beneficiary_tax_id_fingerprint", "beneficiary_tax_id_hint"),
                rs.getBoolean("beneficiary_new"), instant(rs, "assessed_at"), verdict, new PolicyRevision(rs.getString("policy_revision")),
                Rows.uuids(rs.getArray("applied_blocks")).stream().map(BlockId::new).toList(), instant(rs, "review_deadline"), resolution);
    }

    private static String text(List<PaymentSignal> signals) {
        return Rows.joined(signals, signal -> signal.code() + ":" + signal.outcome());
    }

    private static List<PaymentSignal> signals(Array array) throws SQLException {
        return Rows.texts(array).stream().map(text -> {
            int separator = text.indexOf(':');
            return new PaymentSignal(PaymentSignalCode.valueOf(text.substring(0, separator)), PaymentDecision.valueOf(text.substring(separator + 1)));
        }).toList();
    }
}
