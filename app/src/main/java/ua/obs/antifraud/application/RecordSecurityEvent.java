package ua.obs.antifraud.application;

import ua.obs.antifraud.audit.AuditContext;
import ua.obs.antifraud.audit.FraudAudit;

import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionOperations;
import ua.obs.antifraud.domain.block.AutomaticTrigger;
import ua.obs.antifraud.domain.block.Block;
import ua.obs.antifraud.domain.block.BlockId;
import ua.obs.antifraud.domain.block.BlockLookup;
import ua.obs.antifraud.domain.block.BlockRepository;
import ua.obs.antifraud.domain.block.BlockSubject;
import ua.obs.antifraud.domain.counterparty.IdentifierFingerprints;
import ua.obs.antifraud.domain.protection.ProtectionPolicy;
import ua.obs.antifraud.domain.security.SecurityEvent;
import ua.obs.antifraud.domain.security.SecurityEventReport;
import ua.obs.antifraud.domain.security.SecurityEventRepository;

/**
 * Use case: record a change to how a customer authenticates or is reached. A contact phone changed to a
 * watchlisted number blocks the customer automatically, as strictly as the watchlist entry demands.
 */
@Service
public class RecordSecurityEvent {
    public record Receipt(SecurityEvent event, Optional<BlockId> protectionBlock) { }

    private final SecurityEventRepository events;
    private final BlockRepository blocks;
    private final IdentifierFingerprints fingerprints;
    private final AutomaticProtection protection;
    private final ProtectionPolicy policy;
    private final SubjectLocks locks;
    private final TransactionOperations transactions;
    private final ActivityTelemetry telemetry;
    private final Clock clock;
    private final FraudAudit audit;

    public RecordSecurityEvent(SecurityEventRepository events, BlockRepository blocks, IdentifierFingerprints fingerprints,
            AutomaticProtection protection, ProtectionPolicy policy, SubjectLocks locks, TransactionOperations transactions,
            ActivityTelemetry telemetry, Clock clock, FraudAudit audit) {
        this.events = events;
        this.blocks = blocks;
        this.fingerprints = fingerprints;
        this.protection = protection;
        this.policy = policy;
        this.locks = locks;
        this.transactions = transactions;
        this.telemetry = telemetry;
        this.clock = clock;
        this.audit = audit;
    }

    public Receipt record(SecurityEventReport report) {
        var fingerprint = report.fingerprint();
        var phone = report.newPhone() == null ? null : fingerprints.of(report.newPhone());
        var result = Objects.requireNonNull(transactions.execute(status -> {
            locks.acquire(List.of("event:" + report.source().uri() + ":" + report.eventId(), "user:" + report.user()));
            Instant now = clock.instant().truncatedTo(ChronoUnit.MICROS);
            var previous = events.find(report.source(), report.eventId());
            if (previous.isPresent()) {
                var replayed = previous.get().replay(fingerprint);
                return new Result(new Receipt(replayed, events.protectionBlock(report.source(), report.eventId())), false, Optional.empty());
            }
            var event = SecurityEvent.accept(report, phone, now);
            events.add(event);
            audit.success(AuditContext.workload(report.source().uri()), "SECURITY_EVENT_RECORDED", "CREATE", "SECURITY_EVENT", report.eventId());
            Optional<Block> placed = Optional.empty();
            if (phone != null) {
                var watchlisted = blocks.activeFor(new BlockLookup(null, null, Set.of(phone)), now).stream().map(Block::effect)
                        .max(Enum::compareTo);
                if (watchlisted.isPresent()) {
                    placed = protection.protect(AutomaticTrigger.WATCHLISTED_CONTACT, new BlockSubject.User(report.user()), watchlisted.get(),
                            policy.contactBlock(), report.eventId().toString(), now);
                    placed.ifPresent(block -> events.recordProtection(report.source(), report.eventId(), block.id()));
                }
            }
            return new Result(new Receipt(event, placed.map(Block::id)), true, placed);
        }));
        if (result.recorded()) {
            telemetry.securityEventRecorded(report.type());
            result.placed().ifPresent(telemetry::protectionTriggered);
        }
        return result.receipt();
    }

    private record Result(Receipt receipt, boolean recorded, Optional<Block> placed) { }
}
