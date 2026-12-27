package ua.obs.antifraud.infrastructure.config;

import java.time.Clock;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionTemplate;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.payment.PaymentRiskPolicy;
import ua.obs.antifraud.domain.policy.RiskPolicy;
import ua.obs.antifraud.domain.protection.ProtectionPolicy;

@Configuration(proxyBeanMethods = false)
class RiskPolicyConfiguration {
    private static final Logger log = LoggerFactory.getLogger(RiskPolicyConfiguration.class);

    @Bean Clock clock() {
        return Clock.systemUTC();
    }

    /** Invalid policy fails startup, before the service accepts a single assessment. */
    @Bean RiskPolicy riskPolicy(RiskPolicyProperties properties) {
        RiskPolicy policy;
        try {
            policy = properties.toPolicy();
        } catch (InvalidValue ex) {
            throw new IllegalStateException("Invalid authentication risk policy configuration: " + ex.getMessage());
        }
        log.info("Authentication risk policy {} active: {}", policy.revision().value(), policy.summary());
        return policy;
    }

    @Bean ProtectionPolicy protectionPolicy(ProtectionProperties properties) {
        try {
            return properties.toPolicy();
        } catch (InvalidValue ex) {
            throw new IllegalStateException("Invalid account protection configuration: " + ex.getMessage());
        }
    }

    @Bean PaymentRiskPolicy paymentRiskPolicy(PaymentPolicyProperties properties) {
        PaymentRiskPolicy policy;
        try {
            policy = properties.toPolicy();
        } catch (InvalidValue ex) {
            throw new IllegalStateException("Invalid payment risk policy configuration: " + ex.getMessage());
        }
        log.info("Payment risk policy {} active: {}", policy.revision().value(), policy.summary());
        return policy;
    }

    /** Each assessment commits on its own, under a short bound so lock waits cannot pile up. */
    @Bean TransactionOperations assessmentTransactions(PlatformTransactionManager manager) {
        var template = new TransactionTemplate(manager);
        template.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        template.setIsolationLevel(TransactionDefinition.ISOLATION_READ_COMMITTED);
        template.setTimeout(5);
        return template;
    }
}
