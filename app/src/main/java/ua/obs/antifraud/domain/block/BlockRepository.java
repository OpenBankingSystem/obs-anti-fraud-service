package ua.obs.antifraud.domain.block;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.WorkloadIdentity;

public interface BlockRepository {
    Optional<Block> findByIdempotencyKey(WorkloadIdentity workload, IdempotencyKey key);

    /** Loads the block and locks it until the surrounding transaction ends. */
    Optional<Block> lockById(BlockId id);

    void add(Block block);

    void recordLift(Block block);

    /** Blocks active at {@code at} for any subject of the lookup; DENY first, bounded in number. */
    List<Block> activeFor(BlockLookup lookup, Instant at);

    /** An analyst can release only the specific STEP_UP blocks recorded in the original assessment. */
    boolean preventsDispatch(BlockLookup lookup, Instant at, List<BlockId> reviewed);

    BlockPage list(BlockQuery query, Instant now);
}
