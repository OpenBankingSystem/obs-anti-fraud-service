package ua.obs.antifraud.domain.security;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.block.BlockId;

public interface SecurityEventRepository {
    Optional<SecurityEvent> find(WorkloadIdentity source, UUID eventId);

    void add(SecurityEvent event);

    void recordProtection(WorkloadIdentity source, UUID eventId, BlockId block);

    Optional<BlockId> protectionBlock(WorkloadIdentity source, UUID eventId);

    /** When the user's most recent sensitive change occurred, if any after {@code since}. */
    Optional<Instant> latestSensitiveChange(UserId user, Instant since);

    /** Includes late reports of changes that occurred before assessment but were unknown to the reviewer. */
    boolean sensitiveChangeReceivedAfter(UserId user, Instant since, Instant assessedAt);
}
