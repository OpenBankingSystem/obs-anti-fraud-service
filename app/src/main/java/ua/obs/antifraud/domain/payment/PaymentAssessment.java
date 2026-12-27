package ua.obs.antifraud.domain.payment;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.RequestFingerprint;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.block.Block;
import ua.obs.antifraud.domain.block.BlockId;
import ua.obs.antifraud.domain.counterparty.CounterpartyFingerprint;
import ua.obs.antifraud.domain.policy.PolicyRevision;
import ua.obs.antifraud.domain.review.ReviewOutcome;
import ua.obs.antifraud.domain.review.ReviewRejected;
import ua.obs.antifraud.domain.review.ReviewResolution;

/**
 * Aggregate root: the risk decision for one revision of one payment. A hold carries a review deadline; only
 * an analyst's release lets a held payment leave, and a hold nobody resolved in time expires as a rejection.
 * Beneficiary identifiers are kept only as fingerprints and hints.
 */
public final class PaymentAssessment {
    private final PaymentAssessmentId id;
    private final WorkloadIdentity caller;
    private final IdempotencyKey idempotencyKey;
    private final RequestFingerprint fingerprint;
    private final ClientId client;
    private final UserId submitter;
    private final PaymentId payment;
    private final long revision;
    private final Money amount;
    private final String paymentType;
    private final CounterpartyFingerprint beneficiaryAccount;
    private final CounterpartyFingerprint beneficiaryTaxId;
    private final boolean beneficiaryNew;
    private final Instant assessedAt;
    private final PaymentVerdict verdict;
    private final PolicyRevision policyRevision;
    private final List<BlockId> appliedBlocks;
    private final Instant reviewDeadline;
    private final ReviewResolution resolution;

    private PaymentAssessment(PaymentAssessmentId id, WorkloadIdentity caller, IdempotencyKey idempotencyKey, RequestFingerprint fingerprint,
            ClientId client, UserId submitter, PaymentId payment, long revision, Money amount, String paymentType,
            CounterpartyFingerprint beneficiaryAccount, CounterpartyFingerprint beneficiaryTaxId, boolean beneficiaryNew, Instant assessedAt,
            PaymentVerdict verdict, PolicyRevision policyRevision, List<BlockId> appliedBlocks, Instant reviewDeadline,
            ReviewResolution resolution) {
        boolean held = verdict != null && verdict.decision() == PaymentDecision.HOLD;
        if (id == null || caller == null || idempotencyKey == null || fingerprint == null || client == null || submitter == null || payment == null
                || revision < 1 || amount == null || paymentType == null || assessedAt == null || verdict == null || policyRevision == null
                || appliedBlocks == null || held != (reviewDeadline != null) || (reviewDeadline != null && !reviewDeadline.isAfter(assessedAt))
                || (resolution != null && !held)) {
            throw new InvalidValue("payment assessment");
        }
        this.id = id;
        this.caller = caller;
        this.idempotencyKey = idempotencyKey;
        this.fingerprint = fingerprint;
        this.client = client;
        this.submitter = submitter;
        this.payment = payment;
        this.revision = revision;
        this.amount = amount;
        this.paymentType = paymentType;
        this.beneficiaryAccount = beneficiaryAccount;
        this.beneficiaryTaxId = beneficiaryTaxId;
        this.beneficiaryNew = beneficiaryNew;
        this.assessedAt = assessedAt;
        this.verdict = verdict;
        this.policyRevision = policyRevision;
        this.appliedBlocks = List.copyOf(appliedBlocks);
        this.reviewDeadline = reviewDeadline;
        this.resolution = resolution;
    }

    /** Decides a fresh instruction. The caller holds the client lock that {@code context.history()} was read under. */
    public static PaymentAssessment assess(PaymentAssessmentId id, PaymentAssessmentRequest request, PaymentRiskPolicy policy,
            PaymentContext context, CounterpartyFingerprint beneficiaryAccount, CounterpartyFingerprint beneficiaryTaxId) {
        var instruction = request.instruction();
        if (!instruction.isFreshAt(context.at())) throw new PaymentRiskRejected.StaleInstruction();
        var verdict = policy.evaluate(context);
        var applied = context.blocks().stream().filter(block -> block.appliesTo(context.parties(), context.at())).map(Block::id).toList();
        return new PaymentAssessment(id, request.caller(), request.idempotencyKey(), request.fingerprint(), instruction.client(),
                instruction.submitter(), instruction.payment(), instruction.revision(), instruction.amount(), instruction.paymentType(),
                beneficiaryAccount, beneficiaryTaxId, !context.history().beneficiaryKnown(), context.at(), verdict, policy.revision(), applied,
                verdict.decision() == PaymentDecision.HOLD ? policy.reviewDeadline(context.at()) : null, null);
    }

    public static PaymentAssessment restore(PaymentAssessmentId id, WorkloadIdentity caller, IdempotencyKey idempotencyKey,
            RequestFingerprint fingerprint, ClientId client, UserId submitter, PaymentId payment, long revision, Money amount, String paymentType,
            CounterpartyFingerprint beneficiaryAccount, CounterpartyFingerprint beneficiaryTaxId, boolean beneficiaryNew, Instant assessedAt,
            PaymentVerdict verdict, PolicyRevision policyRevision, List<BlockId> appliedBlocks, Instant reviewDeadline,
            ReviewResolution resolution) {
        return new PaymentAssessment(id, caller, idempotencyKey, fingerprint, client, submitter, payment, revision, amount, paymentType,
                beneficiaryAccount, beneficiaryTaxId, beneficiaryNew, assessedAt, verdict, policyRevision, appliedBlocks, reviewDeadline, resolution);
    }

    /** An identical retry receives this assessment in its current state, so a released hold reads as released. */
    public PaymentAssessment replay(RequestFingerprint retried) {
        if (!fingerprint.equals(retried)) throw new PaymentRiskRejected.IdempotencyConflict();
        return this;
    }

    public PaymentRiskStatus statusAt(Instant at) {
        return switch (verdict.decision()) {
            case ALLOW -> PaymentRiskStatus.CLEARED;
            case DENY -> PaymentRiskStatus.REJECTED;
            case HOLD -> {
                if (resolution != null) yield resolution.outcome() == ReviewOutcome.RELEASE ? PaymentRiskStatus.RELEASED : PaymentRiskStatus.REJECTED;
                yield at.isBefore(reviewDeadline) ? PaymentRiskStatus.PENDING_REVIEW : PaymentRiskStatus.EXPIRED;
            }
        };
    }

    /** Resolves a pending hold. Released, rejected and expired holds are final. */
    public PaymentAssessment resolve(ReviewResolution review) {
        if (statusAt(review.at()) != PaymentRiskStatus.PENDING_REVIEW) throw new ReviewRejected.NotPending();
        return new PaymentAssessment(id, caller, idempotencyKey, fingerprint, client, submitter, payment, revision, amount, paymentType,
                beneficiaryAccount, beneficiaryTaxId, beneficiaryNew, assessedAt, verdict, policyRevision, appliedBlocks, reviewDeadline, review);
    }

    public PaymentAssessmentId id() { return id; }
    public WorkloadIdentity caller() { return caller; }
    public IdempotencyKey idempotencyKey() { return idempotencyKey; }
    public RequestFingerprint fingerprint() { return fingerprint; }
    public ClientId client() { return client; }
    public UserId submitter() { return submitter; }
    public PaymentId payment() { return payment; }
    public long revision() { return revision; }
    public Money amount() { return amount; }
    public String paymentType() { return paymentType; }
    public Optional<CounterpartyFingerprint> beneficiaryAccount() { return Optional.ofNullable(beneficiaryAccount); }
    public Optional<CounterpartyFingerprint> beneficiaryTaxId() { return Optional.ofNullable(beneficiaryTaxId); }
    public boolean beneficiaryNew() { return beneficiaryNew; }
    public Instant assessedAt() { return assessedAt; }
    public PaymentVerdict verdict() { return verdict; }
    public PolicyRevision policyRevision() { return policyRevision; }
    public List<BlockId> appliedBlocks() { return appliedBlocks; }
    public Optional<Instant> reviewDeadline() { return Optional.ofNullable(reviewDeadline); }
    public Optional<ReviewResolution> resolution() { return Optional.ofNullable(resolution); }
}
