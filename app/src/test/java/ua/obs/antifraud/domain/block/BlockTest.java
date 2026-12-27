package ua.obs.antifraud.domain.block;

import static org.assertj.core.api.Assertions.*;
import static ua.obs.antifraud.domain.DomainFixtures.*;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.network.IpNetwork;

class BlockTest {
    static final Actor OPERATOR = new Actor(new WorkloadIdentity("spiffe://obs.test/operator"), EmployeeId.parse("7d4f3c52-8b2e-4e0a-9c6f-1a2b3c4d5e6f"));
    static final CaseReference CASE = new CaseReference("FRAUD-2026-0142");

    @Test void requiresAnExpiryInTheFutureAndAtMostNinetyDaysAhead() {
        var user = new BlockSubject.User(new UserId(uuid7()));
        assertThat(place(user, BlockEffect.DENY, NOW.plus(Block.MAX_DURATION)).expiresAt()).isEqualTo(NOW.plus(Block.MAX_DURATION));
        for (var expiry : List.of(NOW, NOW.minusSeconds(1), NOW.plus(Block.MAX_DURATION).plusNanos(1000)))
            assertThatThrownBy(() -> place(user, BlockEffect.DENY, expiry)).isInstanceOf(InvalidValue.class);
    }

    @Test void limitsHowBroadAnOperatorNetworkBlockCanBe() {
        assertThat(new BlockSubject.Network(IpNetwork.parse("10.20.0.0/16")).network().prefix()).isEqualTo(16);
        assertThat(new BlockSubject.Network(IpNetwork.parse("2001:db8::/32")).network().prefix()).isEqualTo(32);
        assertThatThrownBy(() -> new BlockSubject.Network(IpNetwork.parse("10.20.0.0/15"))).isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> new BlockSubject.Network(IpNetwork.parse("2001:db8::/31"))).isInstanceOf(InvalidValue.class);
        assertThatThrownBy(() -> new BlockSubject.Network(IpNetwork.parse("0.0.0.0/0"))).isInstanceOf(InvalidValue.class);
    }

    @Test void acceptsCaseIdentifiersButNotFreeText() {
        for (String valid : List.of("FRAUD-2026-0142", "INC:42/a#1", "x", "a".repeat(128)))
            assertThat(new CaseReference(valid).value()).isEqualTo(valid);
        for (String invalid : List.of("", " FRAUD-1", "John Smith", "-leading", "card 4111111111111111", "a".repeat(129), "case\n1"))
            assertThatThrownBy(() -> new CaseReference(invalid)).as(invalid).isInstanceOf(InvalidValue.class);
    }

    @Test void identifiesEmployeesByCanonicalUuid() {
        assertThat(EmployeeId.parse("7d4f3c52-8b2e-4e0a-9c6f-1a2b3c4d5e6f")).hasToString("7d4f3c52-8b2e-4e0a-9c6f-1a2b3c4d5e6f");
        for (String invalid : List.of("", "7D4F3C52-8B2E-4E0A-9C6F-1A2B3C4D5E6F", "employee-1", "7d4f3c52-8b2e-4e0a-1c6f-1a2b3c4d5e6f"))
            assertThatThrownBy(() -> EmployeeId.parse(invalid)).as(invalid).isInstanceOf(InvalidValue.class);
    }

    @Test void appliesOnlyToItsSubjectWhileActive() {
        var customer = new UserId(uuid7());
        var userBlock = place(new BlockSubject.User(customer), BlockEffect.DENY, NOW.plus(Duration.ofHours(1)));
        assertThat(userBlock.appliesTo(attempt(customer, "198.51.100.1", NOW, "agent"), NOW)).isTrue();
        assertThat(userBlock.appliesTo(attempt("198.51.100.1"), NOW)).isFalse();
        var networkBlock = place(new BlockSubject.Network(IpNetwork.parse("198.51.100.0/24")), BlockEffect.STEP_UP, NOW.plus(Duration.ofHours(1)));
        assertThat(networkBlock.appliesTo(attempt("198.51.100.200"), NOW)).isTrue();
        assertThat(networkBlock.appliesTo(attempt("198.51.101.1"), NOW)).isFalse();
        assertThat(networkBlock.appliesTo(attempt("2001:db8::1"), NOW)).isFalse();
        assertThat(networkBlock.statusAt(NOW.plus(Duration.ofHours(1)))).isEqualTo(BlockStatus.EXPIRED);
        assertThat(networkBlock.appliesTo(attempt("198.51.100.200"), NOW.plus(Duration.ofHours(1)))).isFalse();
    }

    @Test void liftingIsRecordedOnceAndNeverRevivesOrRewritesABlock() {
        var block = place(new BlockSubject.User(new UserId(uuid7())), BlockEffect.DENY, NOW.plus(Duration.ofHours(1)));
        var lifted = block.lift(OPERATOR, new CaseReference("FRAUD-2026-0142-closed"), NOW.plusSeconds(60));
        assertThat(lifted.statusAt(NOW.plusSeconds(61))).isEqualTo(BlockStatus.LIFTED);
        assertThat(lifted.lift()).hasValueSatisfying(lift -> assertThat(lift.at()).isEqualTo(NOW.plusSeconds(60)));
        assertThat(lifted.lift(OPERATOR, new CaseReference("OTHER"), NOW.plusSeconds(120))).isSameAs(lifted);
        assertThat(block.statusAt(NOW)).isEqualTo(BlockStatus.ACTIVE);
        assertThat(block.lift(OPERATOR, CASE, NOW.plus(Duration.ofHours(2)))).isSameAs(block);
        // A replica whose clock lags the one that placed the block still records a lift that follows the placement.
        assertThat(block.lift(OPERATOR, CASE, NOW.minusSeconds(1)).lift()).hasValueSatisfying(lift -> assertThat(lift.at()).isEqualTo(NOW));
    }

    @Test void replaysOnlyTheIdenticalPlacement() {
        var subject = new BlockSubject.User(new UserId(uuid7()));
        var key = new IdempotencyKey("place-1");
        var placement = new BlockPlacement(OPERATOR, key, subject, BlockEffect.DENY, NOW.plus(Duration.ofHours(1)), CASE);
        var block = Block.place(new BlockId(uuid7()), placement, NOW);
        assertThat(block.replay(new BlockPlacement(OPERATOR, key, subject, BlockEffect.DENY, NOW.plus(Duration.ofHours(1)).plusNanos(1), CASE)
                .fingerprint())).isSameAs(block);
        for (var altered : List.of(new BlockPlacement(OPERATOR, key, subject, BlockEffect.STEP_UP, NOW.plus(Duration.ofHours(1)), CASE),
                new BlockPlacement(OPERATOR, key, subject, BlockEffect.DENY, NOW.plus(Duration.ofHours(2)), CASE),
                new BlockPlacement(new Actor(OPERATOR.workload(), new EmployeeId(UUID.randomUUID())), key, subject, BlockEffect.DENY,
                        NOW.plus(Duration.ofHours(1)), CASE)))
            assertThatThrownBy(() -> block.replay(altered.fingerprint())).isInstanceOf(BlockRejected.IdempotencyConflict.class);
    }

    static Block place(BlockSubject subject, BlockEffect effect, Instant expiresAt) {
        return Block.place(new BlockId(uuid7()), new BlockPlacement(OPERATOR, new IdempotencyKey(uuid7().toString()), subject, effect,
                expiresAt, CASE), NOW);
    }
}
