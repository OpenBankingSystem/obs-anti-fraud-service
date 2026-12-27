package ua.obs.antifraud.application;

import ua.obs.antifraud.audit.AuditContext;
import ua.obs.antifraud.audit.FraudAudit;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Objects;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionOperations;
import ua.obs.antifraud.domain.assessment.DecisionId;
import ua.obs.antifraud.domain.assessment.RiskAssessmentRepository;
import ua.obs.antifraud.domain.block.Actor;
import ua.obs.antifraud.domain.block.AutomaticTrigger;
import ua.obs.antifraud.domain.block.Block;
import ua.obs.antifraud.domain.block.BlockEffect;
import ua.obs.antifraud.domain.block.BlockSubject;
import ua.obs.antifraud.domain.block.CaseReference;
import ua.obs.antifraud.domain.payment.PaymentAssessment;
import ua.obs.antifraud.domain.payment.PaymentAssessmentId;
import ua.obs.antifraud.domain.payment.PaymentAssessmentRepository;
import ua.obs.antifraud.domain.payment.ReviewPage;
import ua.obs.antifraud.domain.payment.ReviewQuery;
import ua.obs.antifraud.domain.protection.ProtectionPolicy;
import ua.obs.antifraud.domain.review.AssessmentLabel;
import ua.obs.antifraud.domain.review.LabelRecord;
import ua.obs.antifraud.domain.review.LabelRepository;
import ua.obs.antifraud.domain.review.ReviewOutcome;
import ua.obs.antifraud.domain.review.ReviewRejected;
import ua.obs.antifraud.domain.review.ReviewResolution;

/**
 * Use cases for analysts: work the queue of held payments and label decisions. Every resolution is also a
 * label, so the labels form one ground-truth dataset; confirmed fraud watchlists the beneficiary account.
 */
@Service
public class ReviewDecisions {
    private static final Logger log = LoggerFactory.getLogger(ReviewDecisions.class);
    private final PaymentAssessmentRepository payments;
    private final RiskAssessmentRepository logins;
    private final LabelRepository labels;
    private final AutomaticProtection protection;
    private final ProtectionPolicy policy;
    private final TransactionOperations transactions;
    private final ActivityTelemetry telemetry;
    private final Clock clock;
    private final FraudAudit audit;

    public ReviewDecisions(PaymentAssessmentRepository payments, RiskAssessmentRepository logins, LabelRepository labels,
            AutomaticProtection protection, ProtectionPolicy policy, TransactionOperations transactions, ActivityTelemetry telemetry, Clock clock, FraudAudit audit) {
        this.payments = payments;
        this.logins = logins;
        this.labels = labels;
        this.protection = protection;
        this.policy = policy;
        this.transactions = transactions;
        this.telemetry = telemetry;
        this.clock = clock;
        this.audit = audit;
    }

    public ReviewPage reviews(ReviewQuery query) {
        return payments.reviews(query, now());
    }

    /** Repeating the identical resolution returns the resolved review, so a retried request is harmless. */
    public PaymentAssessment resolve(PaymentAssessmentId id, Actor actor, ReviewOutcome outcome, AssessmentLabel label, CaseReference caseReference) {
        var result = Objects.requireNonNull(transactions.execute(status -> {
            var assessment = payments.lockById(id).orElseThrow(ReviewRejected.NotFound::new);
            var existing = assessment.resolution();
            if (existing.isPresent() && existing.get().outcome() == outcome && existing.get().label() == label
                    && existing.get().actor().equals(actor) && existing.get().caseReference().equals(caseReference)) {
                return new Result(assessment, false, Optional.empty());
            }
            Instant now = now();
            var resolved = assessment.resolve(new ReviewResolution(actor, outcome, label, caseReference, now));
            payments.recordResolution(resolved);
            audit.success(audit.actor(actor).withClient(resolved.client().value()), "FRAUD_PAYMENT_REVIEW_RESOLVED", "UPDATE", "PAYMENT_RISK_ASSESSMENT", id.value());
            labels.add(new LabelRecord(LabelRecord.LabelledKind.PAYMENT, id.value(), label, actor, caseReference, now));
            Optional<Block> placed = Optional.empty();
            if (label == AssessmentLabel.CONFIRMED_FRAUD && resolved.beneficiaryAccount().isPresent()) {
                placed = protection.protect(AutomaticTrigger.CONFIRMED_FRAUD, new BlockSubject.Counterparty(resolved.beneficiaryAccount().get()),
                        BlockEffect.DENY, policy.confirmedFraudBlock(), id.toString(), now);
            }
            return new Result(resolved, true, placed);
        }));
        if (result.changed()) {
            var resolution = result.assessment().resolution().orElseThrow();
            log.info("Payment review {} resolved: outcome={} label={} case={} employee={} workload={}", id, resolution.outcome(),
                    resolution.label(), resolution.caseReference().value(), resolution.actor().employee(), resolution.actor().workload().uri());
            telemetry.reviewResolved(resolution);
            result.placed().ifPresent(telemetry::protectionTriggered);
        }
        return result.assessment();
    }

    public void labelAuthentication(DecisionId decision, Actor actor, AssessmentLabel label, CaseReference caseReference) {
        transactions.executeWithoutResult(status -> {
            logins.findById(decision).orElseThrow(ReviewRejected.NotFound::new);
            labels.add(new LabelRecord(LabelRecord.LabelledKind.AUTHENTICATION, decision.value(), label, actor, caseReference, now()));
            audit.success(audit.actor(actor), "FRAUD_AUTHENTICATION_DECISION_LABELLED", "UPDATE", "AUTHENTICATION_RISK_ASSESSMENT", decision.value());
        });
        log.info("Authentication decision {} labelled {}: case={} employee={}", decision, label, caseReference.value(), actor.employee());
    }

    public Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.MICROS);
    }

    private record Result(PaymentAssessment assessment, boolean changed, Optional<Block> placed) { }
}
