package ua.obs.antifraud.domain.payment;

import java.time.Duration;
import java.util.Optional;
import ua.obs.antifraud.domain.block.BlockEffect;
import ua.obs.antifraud.domain.policy.RiskDecision;

/** A deterministic payment check that may demand a hold or a denial. */
public sealed interface PaymentRule {
    PaymentSignalCode code();

    Optional<PaymentSignal> evaluate(PaymentContext context);

    /** Blocks on the submitter or a beneficiary identifier. A step-up block means "a person must look": hold. */
    record ActiveBlock() implements PaymentRule {
        @Override public PaymentSignalCode code() {
            return PaymentSignalCode.ACTIVE_BLOCK;
        }

        @Override public Optional<PaymentSignal> evaluate(PaymentContext context) {
            return context.blocks().stream().filter(block -> block.appliesTo(context.parties(), context.at()))
                    .map(block -> block.effect() == BlockEffect.DENY ? PaymentDecision.DENY : PaymentDecision.HOLD)
                    .reduce(PaymentDecision::escalate).map(outcome -> new PaymentSignal(code(), outcome));
        }
    }

    record NewBeneficiaryAfterSecurityChange(Duration window) implements PaymentRule {
        @Override public PaymentSignalCode code() {
            return PaymentSignalCode.NEW_BENEFICIARY_AFTER_SECURITY_CHANGE;
        }

        @Override public Optional<PaymentSignal> evaluate(PaymentContext context) {
            boolean recent = context.lastSensitiveChange().filter(at -> !at.isBefore(context.at().minus(window))).isPresent();
            return !context.history().beneficiaryKnown() && recent ? hold(code()) : Optional.empty();
        }
    }

    record NewBeneficiaryAfterRiskyLogin() implements PaymentRule {
        @Override public PaymentSignalCode code() {
            return PaymentSignalCode.NEW_BENEFICIARY_AFTER_RISKY_LOGIN;
        }

        @Override public Optional<PaymentSignal> evaluate(PaymentContext context) {
            boolean risky = context.riskiestLogin().filter(decision -> decision != RiskDecision.ALLOW).isPresent();
            return !context.history().beneficiaryKnown() && risky ? hold(code()) : Optional.empty();
        }
    }

    /** Needs enough history to know what is normal; a young client's first payments are not anomalies. */
    record AmountAnomaly(int multiplier, int minimumHistory) implements PaymentRule {
        @Override public PaymentSignalCode code() {
            return PaymentSignalCode.AMOUNT_ANOMALY;
        }

        @Override public Optional<PaymentSignal> evaluate(PaymentContext context) {
            var history = context.history();
            if (history.priorPaymentsInCurrency() < minimumHistory) return Optional.empty();
            long largest = history.largestPaymentInCurrency();
            boolean anomalous = largest <= Long.MAX_VALUE / multiplier && context.instruction().amount().amountMinor() > largest * multiplier;
            return anomalous ? hold(code()) : Optional.empty();
        }
    }

    record BeneficiaryFanOut(int holdAt, int denyAt) implements PaymentRule {
        @Override public PaymentSignalCode code() {
            return PaymentSignalCode.BENEFICIARY_FAN_OUT;
        }

        @Override public Optional<PaymentSignal> evaluate(PaymentContext context) {
            if (context.history().beneficiaryKnown()) return Optional.empty();
            int observed = context.history().newBeneficiaries();
            if (observed >= denyAt) return Optional.of(new PaymentSignal(code(), PaymentDecision.DENY));
            return observed >= holdAt ? hold(code()) : Optional.empty();
        }
    }

    private static Optional<PaymentSignal> hold(PaymentSignalCode code) {
        return Optional.of(new PaymentSignal(code, PaymentDecision.HOLD));
    }
}
