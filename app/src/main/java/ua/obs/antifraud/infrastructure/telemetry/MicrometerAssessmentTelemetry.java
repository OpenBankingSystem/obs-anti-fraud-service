package ua.obs.antifraud.infrastructure.telemetry;

import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.stereotype.Component;
import ua.obs.antifraud.application.ActivityTelemetry;
import ua.obs.antifraud.application.AssessmentTelemetry;
import ua.obs.antifraud.application.BlockTelemetry;
import ua.obs.antifraud.domain.assessment.AssessmentRejected;
import ua.obs.antifraud.domain.assessment.RiskAssessment;
import ua.obs.antifraud.domain.block.Block;
import ua.obs.antifraud.domain.block.BlockOrigin;
import ua.obs.antifraud.domain.outcome.AuthenticationOutcomeType;
import ua.obs.antifraud.domain.payment.PaymentAssessment;
import ua.obs.antifraud.domain.review.ReviewResolution;
import ua.obs.antifraud.domain.security.SecurityEventType;

/**
 * Low-cardinality counters for alerting on decision mix, rule activity, rejected requests and operator
 * actions. {@code antifraud.shadow.decisions} pairs each enforced decision with the would-be decision, so
 * the effect of promoting shadow rules is a ratio of two counters.
 */
@Component
class MicrometerAssessmentTelemetry implements AssessmentTelemetry, BlockTelemetry, ActivityTelemetry {
    private final MeterRegistry registry;

    MicrometerAssessmentTelemetry(MeterRegistry registry) {
        this.registry = registry;
    }

    @Override public void issued(RiskAssessment assessment) {
        var verdict = assessment.verdict();
        registry.counter("antifraud.assessments", "decision", verdict.decision().name(), "reason", verdict.reason().name()).increment();
        for (var signal : verdict.signals()) {
            registry.counter("antifraud.signals", "signal", signal.code().name(), "outcome", signal.outcome().name()).increment();
        }
        verdict.shadow().ifPresent(shadow -> {
            registry.counter("antifraud.shadow.decisions", "decision", verdict.decision().name(),
                    "shadow_decision", shadow.decision().name()).increment();
            for (var signal : shadow.signals()) {
                registry.counter("antifraud.shadow.signals", "signal", signal.code().name(), "outcome", signal.outcome().name()).increment();
            }
        });
    }

    @Override public void rejected(AssessmentRejected rejection) {
        registry.counter("antifraud.rejections", "code", rejection.code()).increment();
    }

    @Override public void placed(Block block) {
        registry.counter("antifraud.blocks", "action", "placed", "effect", block.effect().name(), "subject", kind(block)).increment();
    }

    @Override public void lifted(Block block) {
        registry.counter("antifraud.blocks", "action", "lifted", "effect", block.effect().name(), "subject", kind(block)).increment();
    }

    @Override public void outcomeRecorded(AuthenticationOutcomeType type) {
        registry.counter("antifraud.authentication.outcomes", "outcome", type.name()).increment();
    }

    @Override public void securityEventRecorded(SecurityEventType type) {
        registry.counter("antifraud.security.events", "type", type.name()).increment();
    }

    @Override public void paymentAssessed(PaymentAssessment assessment) {
        var verdict = assessment.verdict();
        registry.counter("antifraud.payments", "decision", verdict.decision().name(), "reason", verdict.reason().name()).increment();
        for (var signal : verdict.signals()) {
            registry.counter("antifraud.payment.signals", "signal", signal.code().name(), "outcome", signal.outcome().name()).increment();
        }
        verdict.shadow().ifPresent(shadow -> {
            registry.counter("antifraud.payment.shadow.decisions", "decision", verdict.decision().name(), "shadow_decision", shadow.name())
                    .increment();
            for (var signal : verdict.shadowSignals()) {
                registry.counter("antifraud.payment.shadow.signals", "signal", signal.code().name(), "outcome", signal.outcome().name())
                        .increment();
            }
        });
    }

    @Override public void reviewResolved(ReviewResolution resolution) {
        registry.counter("antifraud.reviews", "outcome", resolution.outcome().name(), "label", resolution.label().name()).increment();
    }

    @Override public void protectionTriggered(Block block) {
        String trigger = block.origin() instanceof BlockOrigin.Policy policy ? policy.trigger().name() : "OPERATOR";
        registry.counter("antifraud.protection.blocks", "trigger", trigger, "effect", block.effect().name()).increment();
    }

    private static String kind(Block block) {
        return block.subject().kind();
    }
}
