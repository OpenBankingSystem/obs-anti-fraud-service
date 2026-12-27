package ua.obs.antifraud.infrastructure.persistence;

import java.sql.Array;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Collectors;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.RequestFingerprint;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.assessment.DecisionId;
import ua.obs.antifraud.domain.assessment.RiskAssessment;
import ua.obs.antifraud.domain.assessment.RiskAssessmentRepository;
import ua.obs.antifraud.domain.attempt.AttemptId;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.block.BlockId;
import ua.obs.antifraud.domain.network.IpAddress;
import ua.obs.antifraud.domain.policy.AssurancePolicy;
import ua.obs.antifraud.domain.policy.PolicyRevision;
import ua.obs.antifraud.domain.policy.ReasonCode;
import ua.obs.antifraud.domain.policy.RiskDecision;
import ua.obs.antifraud.domain.policy.RiskSignal;
import ua.obs.antifraud.domain.policy.ShadowVerdict;
import ua.obs.antifraud.domain.policy.SignalCode;
import ua.obs.antifraud.domain.policy.Verdict;

@Repository
class JdbcRiskAssessmentRepository implements RiskAssessmentRepository {
    private final JdbcClient jdbc;

    JdbcRiskAssessmentRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    private static final String COLUMNS = """
            decision_id, caller, idempotency_key, payload_hash, user_id, authentication_attempt_id, host(client_ip) AS client_ip, received_at,
            valid_until, decision, reason_code, required_assurance_policy, signals, shadow_decision, shadow_signals, policy_revision,
            applied_blocks
            """;

    @Override public Optional<RiskAssessment> findByIdempotencyKey(WorkloadIdentity caller, IdempotencyKey key) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM anti_fraud.authentication_assessments WHERE caller = :caller AND idempotency_key = :key")
                .param("caller", caller.uri()).param("key", key.value()).query((rs, row) -> assessment(rs)).optional();
    }

    @Override public Optional<RiskAssessment> findById(DecisionId id) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM anti_fraud.authentication_assessments WHERE decision_id = :id")
                .param("id", id.value()).query((rs, row) -> assessment(rs)).optional();
    }

    @Override public Optional<RiskDecision> riskiestDecisionSince(UserId user, Instant since) {
        return jdbc.sql("""
                SELECT decision FROM anti_fraud.authentication_assessments
                 WHERE user_id = :user AND received_at > :since
                 ORDER BY CASE decision WHEN 'DENY' THEN 2 WHEN 'STEP_UP' THEN 1 ELSE 0 END DESC LIMIT 1
                """).param("user", user.value()).param("since", utc(since))
                .query((rs, row) -> RiskDecision.valueOf(rs.getString("decision"))).optional();
    }

    private static RiskAssessment assessment(ResultSet rs) throws SQLException {
        return RiskAssessment.restore(new DecisionId(rs.getObject("decision_id", UUID.class)), new WorkloadIdentity(rs.getString("caller")),
                new IdempotencyKey(rs.getString("idempotency_key")), new RequestFingerprint(rs.getBytes("payload_hash")),
                new UserId(rs.getObject("user_id", UUID.class)), new AttemptId(rs.getObject("authentication_attempt_id", UUID.class)),
                IpAddress.parse(rs.getString("client_ip")), instant(rs, "received_at"), instant(rs, "valid_until"), verdict(rs),
                new PolicyRevision(rs.getString("policy_revision")), appliedBlocks(rs));
    }

    @Override public boolean existsForAttempt(WorkloadIdentity caller, AttemptId attempt) {
        return jdbc.sql("""
                SELECT EXISTS (SELECT 1 FROM anti_fraud.authentication_assessments
                                WHERE caller = :caller AND authentication_attempt_id = :attempt)
                """).param("caller", caller.uri()).param("attempt", attempt.value()).query(Boolean.class).single();
    }

    @Override public void add(RiskAssessment assessment) {
        var verdict = assessment.verdict();
        jdbc.sql("""
                INSERT INTO anti_fraud.authentication_assessments
                    (decision_id, caller, idempotency_key, payload_hash, user_id, authentication_attempt_id, client_ip, client_network,
                     received_at, valid_until, decision, reason_code, required_assurance_policy, signals, shadow_decision, shadow_signals,
                     policy_revision, applied_blocks)
                VALUES (:id, :caller, :key, :fingerprint, :user, :attempt, CAST(:ip AS inet), CAST(:network AS cidr),
                        :received, :valid, :decision, :reason, :assurance, string_to_array(:signals, ','), :shadowDecision,
                        string_to_array(:shadowSignals, ','), :revision, CAST(string_to_array(:blocks, ',') AS uuid[]))
                """).param("id", assessment.id().value()).param("caller", assessment.caller().uri())
                .param("key", assessment.idempotencyKey().value()).param("fingerprint", assessment.fingerprint().digest())
                .param("user", assessment.user().value()).param("attempt", assessment.attempt().value())
                .param("ip", assessment.clientAddress().toString()).param("network", assessment.clientNetwork().toString())
                .param("received", utc(assessment.receivedAt())).param("valid", utc(assessment.validUntil()))
                .param("decision", verdict.decision().name()).param("reason", verdict.reason().name())
                .param("assurance", verdict.assurance().map(AssurancePolicy::id).orElse(null))
                .param("signals", text(verdict.signals()))
                .param("shadowDecision", verdict.shadow().map(shadow -> shadow.decision().name()).orElse(null))
                .param("shadowSignals", verdict.shadow().map(shadow -> text(shadow.signals())).orElse(""))
                .param("revision", assessment.policyRevision().value())
                .param("blocks", assessment.appliedBlocks().stream().map(BlockId::toString).collect(Collectors.joining(",")))
                .update();
    }

    private static Verdict verdict(ResultSet rs) throws SQLException {
        String assurance = rs.getString("required_assurance_policy");
        String shadowDecision = rs.getString("shadow_decision");
        var shadow = shadowDecision == null ? null
                : new ShadowVerdict(RiskDecision.valueOf(shadowDecision), signals(rs.getArray("shadow_signals")));
        return new Verdict(RiskDecision.valueOf(rs.getString("decision")), ReasonCode.valueOf(rs.getString("reason_code")),
                assurance == null ? null : new AssurancePolicy(assurance), signals(rs.getArray("signals")), shadow);
    }

    /** Signals are stored as {@code CODE:OUTCOME}; both parts are enum names, so neither contains the separator. */
    private static String text(List<RiskSignal> signals) {
        return signals.stream().map(signal -> signal.code() + ":" + signal.outcome()).collect(Collectors.joining(","));
    }

    private static List<RiskSignal> signals(Array array) throws SQLException {
        return Arrays.stream((String[])array.getArray()).map(text -> {
            int separator = text.indexOf(':');
            return new RiskSignal(SignalCode.valueOf(text.substring(0, separator)), RiskDecision.valueOf(text.substring(separator + 1)));
        }).toList();
    }

    private static List<BlockId> appliedBlocks(ResultSet rs) throws SQLException {
        return Arrays.stream((UUID[])rs.getArray("applied_blocks").getArray()).map(BlockId::new).toList();
    }

    private static Instant instant(ResultSet rs, String column) throws SQLException {
        return rs.getObject(column, OffsetDateTime.class).toInstant();
    }

    private static OffsetDateTime utc(Instant instant) {
        return OffsetDateTime.ofInstant(instant, ZoneOffset.UTC);
    }
}
