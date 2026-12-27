package ua.obs.antifraud.domain.assessment;

import java.time.Instant;
import java.util.List;
import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.RequestFingerprint;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.attempt.AttemptId;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.block.Block;
import ua.obs.antifraud.domain.block.BlockId;
import ua.obs.antifraud.domain.network.IpAddress;
import ua.obs.antifraud.domain.network.IpNetwork;
import ua.obs.antifraud.domain.policy.PolicyRevision;
import ua.obs.antifraud.domain.policy.RiskContext;
import ua.obs.antifraud.domain.policy.RiskPolicy;
import ua.obs.antifraud.domain.policy.VelocitySnapshot;
import ua.obs.antifraud.domain.policy.Verdict;

/**
 * Aggregate root: one immutable, attempt-bound risk decision. It is both the audit record and the event
 * that later velocity counts. Once issued it is only ever replayed, never refreshed or rebound.
 */
public final class RiskAssessment {
    private final DecisionId id;
    private final WorkloadIdentity caller;
    private final IdempotencyKey idempotencyKey;
    private final RequestFingerprint fingerprint;
    private final UserId user;
    private final AttemptId attempt;
    private final IpAddress clientAddress;
    private final Instant receivedAt;
    private final Instant validUntil;
    private final Verdict verdict;
    private final PolicyRevision policyRevision;
    private final List<BlockId> appliedBlocks;

    private RiskAssessment(DecisionId id, WorkloadIdentity caller, IdempotencyKey idempotencyKey, RequestFingerprint fingerprint,
            UserId user, AttemptId attempt, IpAddress clientAddress, Instant receivedAt, Instant validUntil, Verdict verdict,
            PolicyRevision policyRevision, List<BlockId> appliedBlocks) {
        if (id == null || caller == null || idempotencyKey == null || fingerprint == null || user == null || attempt == null
                || clientAddress == null || receivedAt == null || validUntil == null || !validUntil.isAfter(receivedAt)
                || verdict == null || policyRevision == null || appliedBlocks == null) {
            throw new InvalidValue("risk assessment");
        }
        this.id = id;
        this.caller = caller;
        this.idempotencyKey = idempotencyKey;
        this.fingerprint = fingerprint;
        this.user = user;
        this.attempt = attempt;
        this.clientAddress = clientAddress;
        this.receivedAt = receivedAt;
        this.validUntil = validUntil;
        this.verdict = verdict;
        this.policyRevision = policyRevision;
        this.appliedBlocks = List.copyOf(appliedBlocks);
    }

    /**
     * Decides a fresh attempt. The caller must hold the subject locks that {@code velocity} was read under;
     * {@code blocks} are the operator blocks that may cover the attempt. Those that apply are recorded.
     */
    public static RiskAssessment issue(DecisionId id, AssessmentRequest request, Instant receivedAt, RiskPolicy policy,
            VelocitySnapshot velocity, List<Block> blocks) {
        var attempt = request.attempt();
        if (!attempt.isFreshAt(receivedAt)) throw new AssessmentRejected.StaleAttempt();
        var applied = blocks.stream().filter(block -> block.appliesTo(attempt, receivedAt)).map(Block::id).toList();
        return new RiskAssessment(id, request.caller(), request.idempotencyKey(), request.fingerprint(), attempt.user(),
                attempt.id(), attempt.clientAddress(), receivedAt, policy.validUntil(receivedAt),
                policy.evaluate(new RiskContext(attempt, receivedAt, velocity, blocks)), policy.revision(), applied);
    }

    public static RiskAssessment restore(DecisionId id, WorkloadIdentity caller, IdempotencyKey idempotencyKey,
            RequestFingerprint fingerprint, UserId user, AttemptId attempt, IpAddress clientAddress, Instant receivedAt,
            Instant validUntil, Verdict verdict, PolicyRevision policyRevision, List<BlockId> appliedBlocks) {
        return new RiskAssessment(id, caller, idempotencyKey, fingerprint, user, attempt, clientAddress, receivedAt, validUntil,
                verdict, policyRevision, appliedBlocks);
    }

    /** Returns the original decision for an identical retry while it is still valid. */
    public RiskAssessment replay(RequestFingerprint retried, Instant now) {
        if (!fingerprint.equals(retried)) throw new AssessmentRejected.IdempotencyConflict();
        if (!validUntil.isAfter(now)) throw new AssessmentRejected.DecisionExpired();
        return this;
    }

    public DecisionId id() { return id; }
    public WorkloadIdentity caller() { return caller; }
    public IdempotencyKey idempotencyKey() { return idempotencyKey; }
    public RequestFingerprint fingerprint() { return fingerprint; }
    public UserId user() { return user; }
    public AttemptId attempt() { return attempt; }
    public IpAddress clientAddress() { return clientAddress; }
    public IpNetwork clientNetwork() { return clientAddress.velocityNetwork(); }
    public Instant receivedAt() { return receivedAt; }
    public Instant validUntil() { return validUntil; }
    public Verdict verdict() { return verdict; }
    public PolicyRevision policyRevision() { return policyRevision; }
    public List<BlockId> appliedBlocks() { return appliedBlocks; }
}
