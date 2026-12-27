package ua.obs.antifraud.domain.payment;

import java.util.List;
import java.util.Optional;
import ua.obs.antifraud.domain.InvalidValue;

/**
 * The combined outcome of the enforced payment rules, plus what shadow rules found and would have decided
 * ({@code shadowDecision} is {@code null} when the policy runs no shadow rules).
 */
public record PaymentVerdict(PaymentDecision decision, PaymentReason reason, List<PaymentSignal> signals, List<PaymentSignal> shadowSignals,
        PaymentDecision shadowDecision) {
    public PaymentVerdict {
        signals = List.copyOf(signals);
        shadowSignals = List.copyOf(shadowSignals);
        if (decision == null || reason == null || reason.decision() != decision
                || signals.stream().anyMatch(signal -> signal.outcome().compareTo(decision) > 0)
                || (shadowDecision == null && !shadowSignals.isEmpty())) {
            throw new InvalidValue("payment verdict");
        }
    }

    static PaymentVerdict of(List<PaymentSignal> signals, List<PaymentSignal> shadowSignals, PaymentDecision shadowDecision) {
        var decision = signals.stream().map(PaymentSignal::outcome).reduce(PaymentDecision.ALLOW, PaymentDecision::escalate);
        var reason = switch (decision) {
            case ALLOW -> PaymentReason.BASELINE_RISK_ACCEPTED;
            case HOLD -> PaymentReason.PAYMENT_REVIEW_REQUIRED;
            case DENY -> signals.stream().filter(signal -> signal.outcome() == PaymentDecision.DENY).findFirst().orElseThrow().code().denial();
        };
        return new PaymentVerdict(decision, reason, signals, shadowSignals, shadowDecision);
    }

    public Optional<PaymentDecision> shadow() {
        return Optional.ofNullable(shadowDecision);
    }
}
