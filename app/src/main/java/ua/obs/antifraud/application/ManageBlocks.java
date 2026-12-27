package ua.obs.antifraud.application;

import ua.obs.antifraud.audit.AuditContext;
import ua.obs.antifraud.audit.FraudAudit;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Objects;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionOperations;
import ua.obs.antifraud.domain.IdentifierGenerator;
import ua.obs.antifraud.domain.block.Actor;
import ua.obs.antifraud.domain.block.Block;
import ua.obs.antifraud.domain.block.BlockId;
import ua.obs.antifraud.domain.block.BlockPage;
import ua.obs.antifraud.domain.block.BlockPlacement;
import ua.obs.antifraud.domain.block.BlockQuery;
import ua.obs.antifraud.domain.block.BlockRejected;
import ua.obs.antifraud.domain.block.BlockRepository;
import ua.obs.antifraud.domain.block.CaseReference;
import ua.obs.antifraud.domain.counterparty.CounterpartyFingerprint;
import ua.obs.antifraud.domain.counterparty.CounterpartyIdentifier;
import ua.obs.antifraud.domain.counterparty.IdentifierFingerprints;

/**
 * Use cases for operators: place, lift and review blocks. Every change is attributed to a workload and an
 * employee and kept forever as part of the block; the log line names the block, never the blocked subject.
 */
@Service
public class ManageBlocks {
    private static final Logger log = LoggerFactory.getLogger(ManageBlocks.class);
    private final BlockRepository blocks;
    private final IdentifierGenerator ids;
    private final SubjectLocks locks;
    private final TransactionOperations transactions;
    private final BlockTelemetry telemetry;
    private final IdentifierFingerprints fingerprints;
    private final Clock clock;
    private final FraudAudit audit;

    public ManageBlocks(BlockRepository blocks, IdentifierGenerator ids, SubjectLocks locks, TransactionOperations transactions,
            BlockTelemetry telemetry, IdentifierFingerprints fingerprints, Clock clock, FraudAudit audit) {
        this.blocks = blocks;
        this.ids = ids;
        this.locks = locks;
        this.transactions = transactions;
        this.telemetry = telemetry;
        this.fingerprints = fingerprints;
        this.clock = clock;
        this.audit = audit;
    }

    /** Idempotent per operator workload and key: an identical retry returns the block in its current state. */
    public Block place(BlockPlacement placement) {
        var fingerprint = placement.fingerprint();
        var outcome = Objects.requireNonNull(transactions.execute(status -> {
            var workload = placement.placedBy().workload();
            locks.acquire(List.of("block-key:" + workload.uri() + ":" + placement.idempotencyKey().value()));
            var previous = blocks.findByIdempotencyKey(workload, placement.idempotencyKey());
            if (previous.isPresent()) return new Outcome(previous.get().replay(fingerprint), false);
            var block = Block.place(new BlockId(ids.next()), placement, now());
            blocks.add(block);
            audit.success(audit.actor(placement.placedBy()), "FRAUD_BLOCK_PLACED", "CREATE", "FRAUD_BLOCK", block.id().value());
            return new Outcome(block, true);
        }));
        if (outcome.changed()) {
            var block = outcome.block();
            log.info("Risk block {} placed: effect={} subject={} expires={} case={} employee={} workload={}", block.id(), block.effect(),
                    block.subject().kind(), block.expiresAt(), block.caseReference().value(), placement.placedBy().employee(),
                    placement.placedBy().workload().uri());
            telemetry.placed(block);
        }
        return outcome.block();
    }

    /** Lifting an already lifted or expired block changes nothing and returns it as it is. */
    public Block lift(BlockId id, Actor by, CaseReference reason) {
        var outcome = Objects.requireNonNull(transactions.execute(status -> {
            var block = blocks.lockById(id).orElseThrow(BlockRejected.NotFound::new);
            var lifted = block.lift(by, reason, now());
            if (lifted == block) return new Outcome(block, false);
            blocks.recordLift(lifted);
            audit.success(audit.actor(by), "FRAUD_BLOCK_LIFTED", "UPDATE", "FRAUD_BLOCK", id.value());
            return new Outcome(lifted, true);
        }));
        if (outcome.changed()) {
            log.info("Risk block {} lifted: case={} employee={} workload={}", id, reason.value(), by.employee(), by.workload().uri());
            telemetry.lifted(outcome.block());
        }
        return outcome.block();
    }

    public BlockPage list(BlockQuery query) {
        return blocks.list(query, now());
    }

    private Instant now() {
        return clock.instant().truncatedTo(ChronoUnit.MICROS);
    }

    /** Watchlist identifiers are known to blocks only by their keyed fingerprint. */
    public CounterpartyFingerprint fingerprint(CounterpartyIdentifier identifier) {
        return fingerprints.of(identifier);
    }

    private record Outcome(Block block, boolean changed) { }
}
