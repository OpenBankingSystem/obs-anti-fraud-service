package ua.obs.antifraud.application;

import ua.obs.antifraud.audit.AuditContext;
import ua.obs.antifraud.audit.FraudAudit;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionOperations;
import ua.obs.antifraud.domain.IdentifierGenerator;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.assessment.RiskAssessmentRepository;
import ua.obs.antifraud.domain.block.BlockLookup;
import ua.obs.antifraud.domain.block.BlockRepository;
import ua.obs.antifraud.domain.counterparty.CounterpartyFingerprint;
import ua.obs.antifraud.domain.counterparty.IdentifierFingerprints;
import ua.obs.antifraud.domain.payment.PaymentAssessment;
import ua.obs.antifraud.domain.payment.PaymentAssessmentId;
import ua.obs.antifraud.domain.payment.PaymentAssessmentRepository;
import ua.obs.antifraud.domain.payment.PaymentAssessmentRequest;
import ua.obs.antifraud.domain.payment.PaymentContext;
import ua.obs.antifraud.domain.payment.PaymentDispatchRequest;
import ua.obs.antifraud.domain.payment.PaymentHistoryReader;
import ua.obs.antifraud.domain.payment.PaymentRiskPolicy;
import ua.obs.antifraud.domain.payment.PaymentRiskRejected;
import ua.obs.antifraud.domain.payment.PaymentRiskStatus;
import ua.obs.antifraud.domain.payment.PaymentSignalCode;
import ua.obs.antifraud.domain.policy.RiskDecision;
import ua.obs.antifraud.domain.security.SecurityEventRepository;

/**
 * Use case: decide whether a signed payment may leave the bank. It brings together the client's payment
 * history, blocks on the parties, the submitter's recent security changes and the risk of their last login.
 */
@Service
public class AssessPaymentRisk {
    private final PaymentAssessmentRepository payments;
    private final PaymentHistoryReader history;
    private final BlockRepository blocks;
    private final SecurityEventRepository events;
    private final RiskAssessmentRepository logins;
    private final IdentifierFingerprints fingerprints;
    private final PaymentRiskPolicy policy;
    private final SubjectLocks locks;
    private final IdentifierGenerator ids;
    private final TransactionOperations transactions;
    private final ActivityTelemetry telemetry;
    private final Clock clock;
    private final FraudAudit audit;

    public AssessPaymentRisk(PaymentAssessmentRepository payments, PaymentHistoryReader history, BlockRepository blocks,
            SecurityEventRepository events, RiskAssessmentRepository logins, IdentifierFingerprints fingerprints, PaymentRiskPolicy policy,
            SubjectLocks locks, IdentifierGenerator ids, TransactionOperations transactions, ActivityTelemetry telemetry, Clock clock, FraudAudit audit) {
        this.payments = payments;
        this.history = history;
        this.blocks = blocks;
        this.events = events;
        this.logins = logins;
        this.fingerprints = fingerprints;
        this.policy = policy;
        this.locks = locks;
        this.ids = ids;
        this.transactions = transactions;
        this.telemetry = telemetry;
        this.clock = clock;
        this.audit = audit;
    }

    public PaymentAssessment assess(PaymentAssessmentRequest request) {
        var fingerprint = request.fingerprint();
        var instruction = request.instruction();
        var account = instruction.beneficiaryAccount() == null ? null : fingerprints.of(instruction.beneficiaryAccount());
        var taxId = instruction.beneficiaryTaxId() == null ? null : fingerprints.of(instruction.beneficiaryTaxId());
        var outcome = Objects.requireNonNull(transactions.execute(status -> {
            var caller = request.caller().uri();
            // The client lock makes history, new-beneficiary counts and the new row one consistent step.
            locks.acquire(List.of("payment-key:" + caller + ":" + request.idempotencyKey().value(),
                    "payment-revision:" + caller + ":" + instruction.payment() + ":" + instruction.revision(), "client:" + instruction.client()));
            Instant now = clock.instant().truncatedTo(ChronoUnit.MICROS);
            var previous = payments.findByIdempotencyKey(request.caller(), request.idempotencyKey());
            if (previous.isPresent()) return new Outcome(previous.get().replay(fingerprint), false);
            if (payments.existsForRevision(request.caller(), instruction.payment(), instruction.revision())) {
                throw new PaymentRiskRejected.RevisionAlreadyAssessed();
            }
            var parties = new HashSet<CounterpartyFingerprint>();
            if (account != null) parties.add(account);
            if (taxId != null) parties.add(taxId);
            var lookup = new BlockLookup(instruction.submitter(), null, parties);
            var context = new PaymentContext(instruction, now, history.history(policy.historyQuery(instruction, account, now)), lookup,
                    blocks.activeFor(lookup, now), events.latestSensitiveChange(instruction.submitter(), policy.securityChangeSince(now)),
                    logins.riskiestDecisionSince(instruction.submitter(), policy.riskyLoginSince(now)));
            var assessment = PaymentAssessment.assess(new PaymentAssessmentId(ids.next()), request, policy, context, account, taxId);
            payments.add(assessment);
            boolean denied = assessment.verdict().decision() == ua.obs.antifraud.domain.payment.PaymentDecision.DENY;
            audit.outcome(AuditContext.workload(request.caller().uri()).withClient(assessment.client().value()), denied ? "PAYMENT_RISK_DENIED" : "PAYMENT_RISK_ASSESSED", "CREATE", "PAYMENT_RISK_ASSESSMENT", assessment.id().value(), denied ? "DENIED" : "SUCCESS", denied ? assessment.verdict().reason().name() : null);
            return new Outcome(assessment, true);
        }));
        if (outcome.issued()) telemetry.paymentAssessed(outcome.assessment());
        return outcome.assessment();
    }

    public record DispatchDecision(PaymentAssessmentId assessmentId, boolean allowed, Instant checkedAt) { }

    /** No replay cache or new assessment. Each attempt reads current controls and records its own audit event. */
    public DispatchDecision checkDispatch(PaymentDispatchRequest request) {
        return Objects.requireNonNull(transactions.execute(tx -> {
            var assessment = dispatchAssessment(request);
            var checkedAt = clock.instant().truncatedTo(ChronoUnit.MICROS);
            var refusal = dispatchRefusal(assessment, checkedAt);
            audit.outcome(AuditContext.workload(request.caller().uri()).withClient(request.client().value()),
                    "PAYMENT_DISPATCH_CHECKED", "SUBMIT", "PAYMENT_RISK_ASSESSMENT", assessment.id().value(),
                    refusal == null ? "SUCCESS" : "DENIED", refusal);
            return new DispatchDecision(assessment.id(), refusal == null, checkedAt);
        }));
    }

    private PaymentAssessment dispatchAssessment(PaymentDispatchRequest request) {
        PaymentAssessment assessment;
        if (request.assessmentId() != null) {
            assessment = payments.findById(request.assessmentId()).filter(request::matches).orElseThrow(PaymentRiskRejected.NotFound::new);
        } else {
            var matches = payments.forPayment(request.caller(), request.client(), request.payment()).stream()
                    .filter(request::matches).limit(2).toList();
            if (matches.size() != 1) throw new PaymentRiskRejected.NotFound();
            assessment = matches.getFirst();
        }
        // A key change must not silently disconnect a queued payment from the current watchlist.
        if (!assessment.beneficiaryAccount().equals(Optional.ofNullable(request.account()).map(fingerprints::of))
                || !assessment.beneficiaryTaxId().equals(Optional.ofNullable(request.taxId()).map(fingerprints::of)))
            throw new PaymentRiskRejected.NotFound();
        return assessment;
    }

    private String dispatchRefusal(PaymentAssessment assessment, Instant now) {
        var status = assessment.statusAt(now);
        if (status != PaymentRiskStatus.CLEARED && status != PaymentRiskStatus.RELEASED) return "PAYMENT_NOT_APPROVED";
        var parties = new HashSet<CounterpartyFingerprint>();
        assessment.beneficiaryAccount().ifPresent(parties::add);
        assessment.beneficiaryTaxId().ifPresent(parties::add);
        var lookup = new BlockLookup(assessment.submitter(), null, parties);
        if (blocks.preventsDispatch(lookup, now, status == PaymentRiskStatus.RELEASED ? assessment.appliedBlocks() : List.of()))
            return "ACTIVE_BLOCK";

        // The original ALLOW/RELEASE itself now appears in history. Keep the original new-beneficiary classification.
        if (!assessment.beneficiaryNew()) return null;
        var change = PaymentSignalCode.NEW_BENEFICIARY_AFTER_SECURITY_CHANGE;
        if (policy.enforces(change)) {
            var since = policy.securityChangeSince(now);
            boolean changed = reviewed(assessment, change)
                    ? events.sensitiveChangeReceivedAfter(assessment.submitter(), since, assessment.assessedAt())
                    : events.latestSensitiveChange(assessment.submitter(), since).isPresent();
            if (changed) return change.name();
        }
        var login = PaymentSignalCode.NEW_BENEFICIARY_AFTER_RISKY_LOGIN;
        if (policy.enforces(login)) {
            var since = policy.riskyLoginSince(now);
            if (reviewed(assessment, login) && since.isBefore(assessment.assessedAt())) since = assessment.assessedAt();
            if (logins.riskiestDecisionSince(assessment.submitter(), since).orElse(RiskDecision.ALLOW) != RiskDecision.ALLOW)
                return login.name();
        }
        return null;
    }

    private static boolean reviewed(PaymentAssessment assessment, PaymentSignalCode code) {
        return assessment.resolution().isPresent() && assessment.verdict().signals().stream().anyMatch(signal -> signal.code() == code);
    }

    /** Only the workload that requested an assessment may read it. */
    public PaymentAssessment get(WorkloadIdentity caller, PaymentAssessmentId id) {
        return payments.findById(id).filter(assessment -> assessment.caller().equals(caller)).orElseThrow(PaymentRiskRejected.NotFound::new);
    }

    public Instant now() {
        return clock.instant();
    }

    private record Outcome(PaymentAssessment assessment, boolean issued) { }
}
