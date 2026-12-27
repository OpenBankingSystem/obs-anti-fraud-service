package ua.obs.antifraud.domain.protection;

import java.time.Duration;
import java.time.Instant;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.block.Block;

/**
 * When the service protects a customer on its own, by placing an automatic block operators can review:
 * <ul>
 *   <li>after {@code failedAttempts} separate login attempts with a correct password but a failed second factor,
 *       none of them followed by a successful one, within {@code failureWindow};</li>
 *   <li>when a contact phone is changed to a watchlisted number;</li>
 *   <li>when an analyst confirms fraud on a held payment: its beneficiary account is watchlisted.</li>
 * </ul>
 */
public record ProtectionPolicy(Duration failureWindow, int failedAttempts, Duration compromiseBlock, Duration contactBlock,
        Duration confirmedFraudBlock) {
    public ProtectionPolicy {
        if (failureWindow == null || failureWindow.compareTo(Duration.ofHours(1)) < 0 || failureWindow.compareTo(Duration.ofDays(7)) > 0
                || failedAttempts < 2 || failedAttempts > 20 || !withinBlockLimits(compromiseBlock) || !withinBlockLimits(contactBlock)
                || !withinBlockLimits(confirmedFraudBlock)) {
            throw new InvalidValue("protection policy");
        }
    }

    public boolean suspectsCompromise(int failedAttemptsSinceLastSuccess) {
        return failedAttemptsSinceLastSuccess >= failedAttempts;
    }

    public Instant failureWindowStart(Instant now) {
        return now.minus(failureWindow);
    }

    private static boolean withinBlockLimits(Duration duration) {
        return duration != null && duration.compareTo(Duration.ofMinutes(5)) >= 0 && duration.compareTo(Block.MAX_DURATION) <= 0;
    }
}
