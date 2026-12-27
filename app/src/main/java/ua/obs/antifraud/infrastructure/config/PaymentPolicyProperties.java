package ua.obs.antifraud.infrastructure.config;

import java.time.Duration;
import java.util.EnumSet;
import java.util.Set;
import org.springframework.boot.context.properties.ConfigurationProperties;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.payment.PaymentRiskPolicy;
import ua.obs.antifraud.domain.payment.PaymentSignalCode;

@ConfigurationProperties("fraud.payment-policy")
public record PaymentPolicyProperties(Duration lookback, Duration securityChangeWindow, Duration riskyLoginWindow, int amountMultiplier,
        int minimumHistory, Duration fanOutWindow, int fanOutHold, int fanOutDeny, Duration reviewDeadline, Set<String> shadowRules) {
    PaymentRiskPolicy toPolicy() {
        var shadow = EnumSet.noneOf(PaymentSignalCode.class);
        if (shadowRules != null) {
            for (String rule : shadowRules) {
                try {
                    shadow.add(PaymentSignalCode.valueOf(rule.strip()));
                } catch (IllegalArgumentException ex) {
                    throw new InvalidValue("payment shadow rule");
                }
            }
        }
        return new PaymentRiskPolicy(lookback, securityChangeWindow, riskyLoginWindow, amountMultiplier, minimumHistory, fanOutWindow, fanOutHold,
                fanOutDeny, reviewDeadline, shadow);
    }
}
