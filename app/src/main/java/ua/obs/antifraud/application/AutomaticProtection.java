package ua.obs.antifraud.application;

import ua.obs.antifraud.audit.AuditContext;
import ua.obs.antifraud.audit.FraudAudit;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.IdentifierGenerator;
import ua.obs.antifraud.domain.block.AutomaticBlock;
import ua.obs.antifraud.domain.block.AutomaticTrigger;
import ua.obs.antifraud.domain.block.Block;
import ua.obs.antifraud.domain.block.BlockEffect;
import ua.obs.antifraud.domain.block.BlockId;
import ua.obs.antifraud.domain.block.BlockLookup;
import ua.obs.antifraud.domain.block.BlockRepository;
import ua.obs.antifraud.domain.block.BlockSubject;
import ua.obs.antifraud.domain.block.CaseReference;

/**
 * Places blocks on behalf of protection policies. Runs inside the caller's transaction, under its locks. A
 * subject already blocked at least as strictly is left alone, so repeated triggers never stack blocks.
 */
@Component
public class AutomaticProtection {
    private static final Logger log = LoggerFactory.getLogger(AutomaticProtection.class);
    private final BlockRepository blocks;
    private final IdentifierGenerator ids;
    private final FraudAudit audit;

    public AutomaticProtection(BlockRepository blocks, IdentifierGenerator ids, FraudAudit audit) {
        this.blocks = blocks;
        this.ids = ids;
        this.audit = audit;
    }

    /** {@code source} identifies the triggering event; it names the block's key and case reference. */
    public Optional<Block> protect(AutomaticTrigger trigger, BlockSubject subject, BlockEffect effect, Duration duration, String source,
            Instant now) {
        var lookup = switch (subject) {
            case BlockSubject.User user -> new BlockLookup(user.user(), null, null);
            case BlockSubject.Counterparty counterparty -> new BlockLookup(null, null, Set.of(counterparty.fingerprint()));
            case BlockSubject.Network network -> throw new IllegalArgumentException("Policies never block networks");
        };
        boolean covered = blocks.activeFor(lookup, now).stream()
                .anyMatch(block -> block.subject().equals(subject) && block.effect().compareTo(effect) >= 0);
        if (covered) return Optional.empty();
        var block = Block.placeAutomatically(new BlockId(ids.next()), new AutomaticBlock(trigger, new IdempotencyKey("auto:" + source),
                subject, effect, now.plus(duration), new CaseReference("AUTO:" + trigger + ":" + source)), now);
        blocks.add(block);
        audit.success(AuditContext.system("fraud-protection"), "FRAUD_PROTECTION_BLOCK_PLACED", "CREATE", "FRAUD_BLOCK", block.id().value());
        log.info("Automatic risk block {} placed: trigger={} effect={} subject={} expires={}", block.id(), trigger, effect, subject.kind(),
                block.expiresAt());
        return Optional.of(block);
    }
}
