package ua.obs.antifraud.interfaces.grpc;

import java.time.Instant;
import java.util.function.Function;
import ua.obs.antifraud.api.v1.BlockEffect;
import ua.obs.antifraud.api.v1.BlockStatus;
import ua.obs.antifraud.api.v1.CounterpartyHint;
import ua.obs.antifraud.api.v1.CounterpartyKind;
import ua.obs.antifraud.api.v1.ListBlocksRequest;
import ua.obs.antifraud.api.v1.ListBlocksResponse;
import ua.obs.antifraud.api.v1.PlaceBlockRequest;
import ua.obs.antifraud.api.v1.RiskBlock;
import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.block.Actor;
import ua.obs.antifraud.domain.block.Block;
import ua.obs.antifraud.domain.block.BlockId;
import ua.obs.antifraud.domain.block.BlockOrigin;
import ua.obs.antifraud.domain.block.BlockPage;
import ua.obs.antifraud.domain.block.BlockPlacement;
import ua.obs.antifraud.domain.block.BlockQuery;
import ua.obs.antifraud.domain.block.BlockSubject;
import ua.obs.antifraud.domain.block.CaseReference;
import ua.obs.antifraud.domain.block.EmployeeId;
import ua.obs.antifraud.domain.counterparty.CounterpartyFingerprint;
import ua.obs.antifraud.domain.counterparty.CounterpartyIdentifier;
import ua.obs.antifraud.domain.counterparty.IdentifierKind;
import ua.obs.antifraud.domain.network.IpAddress;
import ua.obs.antifraud.domain.network.IpNetwork;

/** Anti-corruption layer between the RiskControlService wire contract and the block domain. */
final class BlockMessages {
    private BlockMessages() { }

    static Actor actor(WorkloadIdentity workload, String employeeId) {
        return new Actor(workload, EmployeeId.parse(employeeId));
    }

    /** Operator input is parsed strictly: check digits must be right, or the entry would silently never match. */
    static CounterpartyIdentifier identifier(ua.obs.antifraud.api.v1.CounterpartyIdentifier message) {
        return CounterpartyIdentifier.parse(kind(message.getKind()), message.getValue(), true);
    }

    static IdentifierKind kind(CounterpartyKind kind) {
        return switch (kind) {
            case COUNTERPARTY_KIND_ACCOUNT -> IdentifierKind.ACCOUNT;
            case COUNTERPARTY_KIND_TAX_ID -> IdentifierKind.TAX_ID;
            case COUNTERPARTY_KIND_PHONE -> IdentifierKind.PHONE;
            case COUNTERPARTY_KIND_CARD -> IdentifierKind.CARD;
            case COUNTERPARTY_KIND_UNSPECIFIED, UNRECOGNIZED -> throw new InvalidValue("counterparty kind");
        };
    }

    static CounterpartyHint hint(CounterpartyFingerprint fingerprint) {
        return CounterpartyHint.newBuilder().setKind(switch (fingerprint.kind()) {
            case ACCOUNT -> CounterpartyKind.COUNTERPARTY_KIND_ACCOUNT;
            case TAX_ID -> CounterpartyKind.COUNTERPARTY_KIND_TAX_ID;
            case PHONE -> CounterpartyKind.COUNTERPARTY_KIND_PHONE;
            case CARD -> CounterpartyKind.COUNTERPARTY_KIND_CARD;
        }).setHint(fingerprint.hint()).build();
    }

    static BlockPlacement toPlacement(WorkloadIdentity workload, PlaceBlockRequest request,
            Function<CounterpartyIdentifier, CounterpartyFingerprint> fingerprints) {
        BlockSubject subject = switch (request.getSubjectCase()) {
            case USER_ID -> new BlockSubject.User(UserId.parse(request.getUserId()));
            case NETWORK -> new BlockSubject.Network(IpNetwork.parse(request.getNetwork()));
            case COUNTERPARTY -> new BlockSubject.Counterparty(fingerprints.apply(identifier(request.getCounterparty())));
            case SUBJECT_NOT_SET -> throw new InvalidValue("block subject");
        };
        var effect = switch (request.getEffect()) {
            case BLOCK_EFFECT_STEP_UP -> ua.obs.antifraud.domain.block.BlockEffect.STEP_UP;
            case BLOCK_EFFECT_DENY -> ua.obs.antifraud.domain.block.BlockEffect.DENY;
            case BLOCK_EFFECT_UNSPECIFIED, UNRECOGNIZED -> throw new InvalidValue("block effect");
        };
        if (!request.hasExpiresAt()) throw new InvalidValue("block expiry");
        return new BlockPlacement(actor(workload, request.getEmployeeId()), new IdempotencyKey(request.getIdempotencyKey()), subject,
                effect, ProtoTime.instant(request.getExpiresAt()), new CaseReference(request.getCaseReference()));
    }

    static BlockQuery toQuery(ListBlocksRequest request, Function<CounterpartyIdentifier, CounterpartyFingerprint> fingerprints) {
        int size = request.getPageSize() == 0 ? BlockQuery.DEFAULT_PAGE_SIZE : request.getPageSize();
        var after = request.getPageToken().isEmpty() ? null : BlockId.parse(request.getPageToken());
        boolean inactive = request.getIncludeInactive();
        return switch (request.getFilterCase()) {
            case USER_ID -> new BlockQuery(UserId.parse(request.getUserId()), null, null, inactive, size, after);
            case CLIENT_IP -> new BlockQuery(null, IpAddress.parse(request.getClientIp()), null, inactive, size, after);
            // Lookups use format-only parsing: an analyst checking a number must not be told "invalid" for a typo-free entry.
            case COUNTERPARTY -> new BlockQuery(null, null, fingerprints.apply(CounterpartyIdentifier.parse(
                    kind(request.getCounterparty().getKind()), request.getCounterparty().getValue(), false)), inactive, size, after);
            case FILTER_NOT_SET -> new BlockQuery(null, null, null, inactive, size, after);
        };
    }

    static ListBlocksResponse toResponse(BlockPage page, Instant now) {
        var response = ListBlocksResponse.newBuilder();
        page.blocks().forEach(block -> response.addBlocks(toMessage(block, now)));
        page.next().ifPresent(next -> response.setNextPageToken(next.toString()));
        return response.build();
    }

    static RiskBlock toMessage(Block block, Instant now) {
        var message = RiskBlock.newBuilder().setBlockId(block.id().toString())
                .setEffect(switch (block.effect()) {
                    case STEP_UP -> BlockEffect.BLOCK_EFFECT_STEP_UP;
                    case DENY -> BlockEffect.BLOCK_EFFECT_DENY;
                })
                .setStatus(switch (block.statusAt(now)) {
                    case ACTIVE -> BlockStatus.BLOCK_STATUS_ACTIVE;
                    case EXPIRED -> BlockStatus.BLOCK_STATUS_EXPIRED;
                    case LIFTED -> BlockStatus.BLOCK_STATUS_LIFTED;
                })
                .setCaseReference(block.caseReference().value())
                .setPlacedAt(ProtoTime.timestamp(block.placedAt())).setExpiresAt(ProtoTime.timestamp(block.expiresAt()));
        switch (block.origin()) {
            case BlockOrigin.Operator operator -> message.setPlacedByEmployeeId(operator.actor().employee().toString());
            case BlockOrigin.Policy policy -> message.setPlacedByPolicy(policy.trigger().name());
        }
        switch (block.subject()) {
            case BlockSubject.User user -> message.setUserId(user.user().toString());
            case BlockSubject.Network network -> message.setNetwork(network.network().toString());
            case BlockSubject.Counterparty counterparty -> message.setCounterparty(hint(counterparty.fingerprint()));
        }
        block.lift().ifPresent(lift -> message.setLiftedByEmployeeId(lift.by().employee().toString())
                .setLiftedAt(ProtoTime.timestamp(lift.at())).setLiftCaseReference(lift.caseReference().value()));
        return message.build();
    }
}
