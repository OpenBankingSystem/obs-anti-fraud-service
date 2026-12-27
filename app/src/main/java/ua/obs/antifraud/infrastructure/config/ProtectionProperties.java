package ua.obs.antifraud.infrastructure.config;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import ua.obs.antifraud.domain.protection.ProtectionPolicy;

@ConfigurationProperties("fraud.protection")
public record ProtectionProperties(Duration failureWindow, int failedAttempts, Duration compromiseBlock, Duration contactBlock,
        Duration confirmedFraudBlock) {
    ProtectionPolicy toPolicy() {
        return new ProtectionPolicy(failureWindow, failedAttempts, compromiseBlock, contactBlock, confirmedFraudBlock);
    }
}
