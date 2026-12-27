package ua.obs.antifraud.domain.outcome;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.block.BlockId;

public interface AuthenticationOutcomeRepository {
    Optional<AuthenticationOutcome> findByIdempotencyKey(WorkloadIdentity caller, IdempotencyKey key);

    void add(AuthenticationOutcome outcome);

    /** Links the automatic block this outcome caused, so a replayed report returns it too. */
    void recordProtection(UUID outcomeId, BlockId block);

    Optional<BlockId> protectionBlock(UUID outcomeId);

    /**
     * Distinct authentication attempts of the user with a failed second factor that occurred after
     * {@code since} and after the user's most recent verified second factor.
     */
    int failedAttemptsSinceLastSuccess(UserId user, Instant since);
}
