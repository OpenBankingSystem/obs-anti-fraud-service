package ua.obs.antifraud;

import static org.assertj.core.api.Assertions.*;

import com.google.protobuf.Timestamp;
import io.grpc.Status;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.ConnectionCallback;
import ua.obs.antifraud.api.v1.BlockEffect;
import ua.obs.antifraud.api.v1.BlockStatus;
import ua.obs.antifraud.api.v1.LiftBlockRequest;
import ua.obs.antifraud.api.v1.ListBlocksRequest;
import ua.obs.antifraud.api.v1.PlaceBlockRequest;
import ua.obs.antifraud.api.v1.RiskBlock;
import ua.obs.antifraud.domain.block.Block;
import ua.obs.antifraud.interfaces.grpc.ProtoTime;

/** Operator blocks placed through RiskControlService, and shadow rules recorded next to real decisions. */
class RiskControlIntegrationTest extends IntegrationTestSupport {
    static final String EMPLOYEE = "7d4f3c52-8b2e-4e0a-9c6f-1a2b3c4d5e6f";
    static final String REVIEWER = "2c9a1f0e-3d4b-4a5c-8e7f-6a5b4c3d2e1f";

    @Test void operatorBlockDecidesAuthenticationUntilLiftedAndBothSidesAreAudited() {
        String customer = newUser();
        assertThat(assess(request(customer, "198.51.100.1")).getDecision()).isEqualTo(ALLOW);

        var placed = control(operatorChannel).placeBlock(place(customer, BlockEffect.BLOCK_EFFECT_DENY, Duration.ofHours(1)));
        assertThat(placed.getUserId()).isEqualTo(customer);
        assertThat(placed.getStatus()).isEqualTo(BlockStatus.BLOCK_STATUS_ACTIVE);
        assertThat(placed.getPlacedByEmployeeId()).isEqualTo(EMPLOYEE);
        assertThat(placed.getCaseReference()).isEqualTo("FRAUD-2026-0142");
        assertThat(ProtoTime.instant(placed.getPlacedAt())).isEqualTo(now.get());
        assertThat(placed.getLiftedByEmployeeId()).isEmpty();
        assertThat(placed.hasLiftedAt()).isFalse();

        var denied = assess(request(customer, "198.51.100.2"));
        assertThat(denied.getDecision()).isEqualTo(DENY);
        assertThat(denied.getReasonCode()).isEqualTo("RISK_CONTROL_DENIED");
        assertThat(signals(denied)).isEqualTo("OPERATOR_BLOCK:DENY");
        assertThat(column(denied, "array_to_string(applied_blocks, ',')")).isEqualTo(placed.getBlockId());
        assertThat(assess(request(newUser(), "198.51.100.2")).getDecision()).isEqualTo(ALLOW);

        now.updateAndGet(t -> t.plusSeconds(30));
        var lift = LiftBlockRequest.newBuilder().setBlockId(placed.getBlockId()).setEmployeeId(REVIEWER)
                .setCaseReference("FRAUD-2026-0142-closed").build();
        var lifted = control(operatorChannel).liftBlock(lift);
        assertThat(lifted.getStatus()).isEqualTo(BlockStatus.BLOCK_STATUS_LIFTED);
        assertThat(lifted.getLiftedByEmployeeId()).isEqualTo(REVIEWER);
        assertThat(lifted.getLiftCaseReference()).isEqualTo("FRAUD-2026-0142-closed");
        assertThat(ProtoTime.instant(lifted.getLiftedAt())).isEqualTo(now.get());
        now.updateAndGet(t -> t.plusSeconds(30));
        assertThat(control(operatorChannel).liftBlock(lift.toBuilder().setEmployeeId(EMPLOYEE).build())).isEqualTo(lifted.toBuilder()
                .build());

        assertThat(jdbc.queryForObject("SELECT count(*) FROM anti_fraud.audit_outbox WHERE payload::jsonb->>'action'='FRAUD_BLOCK_PLACED'",Long.class)).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM anti_fraud.audit_outbox WHERE payload::jsonb->>'action'='FRAUD_BLOCK_LIFTED'",Long.class)).isEqualTo(1);
        var after = assess(request(customer, "198.51.100.3"));
        assertThat(after.getReasonCode()).isNotEqualTo("RISK_CONTROL_DENIED");
        assertThat(column(after, "array_to_string(applied_blocks, ',')")).isEmpty();
        assertThat(jdbc.queryForObject("""
                SELECT placed_by_workload || ' ' || placed_by_employee || ' ' || lifted_by_workload || ' ' || lifted_by_employee
                  FROM anti_fraud.risk_blocks
                """, String.class)).isEqualTo(OPERATOR + " " + EMPLOYEE + " " + OPERATOR + " " + REVIEWER);
    }

    @Test void networkBlockStepsUpEveryAddressInsideIt() {
        var placed = control(operatorChannel).placeBlock(place(null, BlockEffect.BLOCK_EFFECT_STEP_UP, Duration.ofHours(1)).toBuilder()
                .setNetwork("198.18.0.0/16").build());
        assertThat(placed.getNetwork()).isEqualTo("198.18.0.0/16");
        var stepped = assess(request(newUser(), "198.18.200.1"));
        assertThat(stepped.getDecision()).isEqualTo(STEP_UP);
        assertThat(stepped.getRequiredAssurancePolicy()).isEqualTo("customer-login-mfa-v1");
        assertThat(signals(stepped)).isEqualTo("OPERATOR_BLOCK:STEP_UP");
        assertThat(assess(request(newUser(), "198.19.0.1")).getDecision()).isEqualTo(ALLOW);
    }

    @Test void placementIsIdempotentAndGuardedAgainstMistakes() {
        String customer = newUser();
        var request = place(customer, BlockEffect.BLOCK_EFFECT_DENY, Duration.ofDays(7));
        var first = control(operatorChannel).placeBlock(request);
        now.updateAndGet(t -> t.plusSeconds(5));
        assertThat(control(operatorChannel).placeBlock(request)).isEqualTo(first);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM anti_fraud.risk_blocks", Integer.class)).isEqualTo(1);
        failure(() -> control(operatorChannel).placeBlock(request.toBuilder().setEffect(BlockEffect.BLOCK_EFFECT_STEP_UP).build()),
                Status.Code.ALREADY_EXISTS, "IDEMPOTENCY_CONFLICT");

        var fresh = request.toBuilder().setIdempotencyKey(newUser());
        for (var invalid : List.of(fresh.clone().setNetwork("10.0.0.0/8"), fresh.clone().setNetwork("10.0.0.1/16"),
                fresh.clone().setExpiresAt(ProtoTime.timestamp(now.get().minusSeconds(1))),
                fresh.clone().setExpiresAt(ProtoTime.timestamp(now.get().plus(Duration.ofDays(90)).plusSeconds(1))),
                fresh.clone().clearExpiresAt(), fresh.clone().setCaseReference("Call from John Smith"), fresh.clone().clearUserId(),
                fresh.clone().setEffect(BlockEffect.BLOCK_EFFECT_UNSPECIFIED), fresh.clone().setEmployeeId("employee-7"),
                fresh.clone().setExpiresAt(Timestamp.newBuilder().setSeconds(Long.MAX_VALUE))))
            failure(() -> control(operatorChannel).placeBlock(invalid.build()), Status.Code.INVALID_ARGUMENT, "INVALID_REQUEST");
        failure(() -> control(operatorChannel).liftBlock(LiftBlockRequest.newBuilder().setBlockId(newUser()).setEmployeeId(EMPLOYEE)
                .setCaseReference("FRAUD-1").build()), Status.Code.NOT_FOUND, "BLOCK_NOT_FOUND");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM anti_fraud.risk_blocks", Integer.class)).isEqualTo(1);
    }

    /** 90 calendar days are an hour shorter over the spring clock change and an hour longer over the autumn one. */
    @Test void longestBlockIsTheSameInEveryTimeZoneAndSeason() {
        control(operatorChannel).placeBlock(place(newUser(), BlockEffect.BLOCK_EFFECT_DENY, Duration.ofHours(1)));
        for (String zone : List.of("UTC", "Europe/Kyiv", "America/New_York"))
            for (String placedAt : List.of("2027-01-15T12:00:00Z", "2027-06-01T12:00:00Z", "2027-09-15T12:00:00Z")) {
                var limit = Instant.parse(placedAt).plus(Block.MAX_DURATION);
                assertThatCode(() -> storeLifetime(zone, placedAt, limit)).as(zone + " " + placedAt).doesNotThrowAnyException();
                assertThatThrownBy(() -> storeLifetime(zone, placedAt, limit.plusSeconds(1))).as(zone + " " + placedAt)
                        .isInstanceOf(DataIntegrityViolationException.class).hasMessageContaining("risk_blocks_bounded_life");
            }
    }

    /** Rewrites the stored lifetime in a session of the given time zone, then rolls back. */
    private void storeLifetime(String zone, String placedAt, Instant expiresAt) {
        jdbc.execute((ConnectionCallback<Void>) connection -> {
            connection.setAutoCommit(false);
            try (var statement = connection.createStatement()) {
                statement.execute("SET LOCAL TIME ZONE '" + zone + "'");
                statement.execute("UPDATE anti_fraud.risk_blocks SET placed_at = '" + placedAt + "', expires_at = '" + expiresAt + "'");
            } finally {
                connection.rollback();
                connection.setAutoCommit(true);
            }
            return null;
        });
    }

    @Test void blocksExpireOnTheirOwnAndListingShowsCurrentState() {
        String customer = newUser();
        var userBlock = control(operatorChannel).placeBlock(place(customer, BlockEffect.BLOCK_EFFECT_DENY, Duration.ofSeconds(60)));
        // Block identifiers are UUIDv7: a later millisecond makes "newest first" deterministic.
        now.updateAndGet(t -> t.plusSeconds(1));
        var networkBlock = control(operatorChannel).placeBlock(place(null, BlockEffect.BLOCK_EFFECT_STEP_UP, Duration.ofHours(1))
                .toBuilder().setNetwork("2001:db8:77::/48").build());

        assertThat(ids(list(ListBlocksRequest.newBuilder()))).containsExactly(networkBlock.getBlockId(), userBlock.getBlockId());
        assertThat(ids(list(ListBlocksRequest.newBuilder().setClientIp("2001:db8:77:1::5")))).containsExactly(networkBlock.getBlockId());
        assertThat(ids(list(ListBlocksRequest.newBuilder().setClientIp("2001:db8:78::5")))).isEmpty();
        assertThat(ids(list(ListBlocksRequest.newBuilder().setUserId(customer)))).containsExactly(userBlock.getBlockId());

        var firstPage = control(operatorChannel).listBlocks(ListBlocksRequest.newBuilder().setEmployeeId(EMPLOYEE).setPageSize(1).build());
        assertThat(firstPage.getBlocksList()).extracting(RiskBlock::getBlockId).containsExactly(networkBlock.getBlockId());
        var secondPage = control(operatorChannel).listBlocks(ListBlocksRequest.newBuilder().setEmployeeId(EMPLOYEE).setPageSize(1)
                .setPageToken(firstPage.getNextPageToken()).build());
        assertThat(secondPage.getBlocksList()).extracting(RiskBlock::getBlockId).containsExactly(userBlock.getBlockId());
        assertThat(secondPage.getNextPageToken()).isEmpty();

        now.updateAndGet(t -> t.plusSeconds(59));
        assertThat(assess(request(customer, "198.51.100.1")).getDecision()).isEqualTo(ALLOW);
        assertThat(ids(list(ListBlocksRequest.newBuilder()))).containsExactly(networkBlock.getBlockId());
        var all = list(ListBlocksRequest.newBuilder().setIncludeInactive(true));
        assertThat(all).extracting(RiskBlock::getStatus).containsExactly(BlockStatus.BLOCK_STATUS_ACTIVE, BlockStatus.BLOCK_STATUS_EXPIRED);
        for (var invalid : List.of(ListBlocksRequest.newBuilder().setPageSize(101), ListBlocksRequest.newBuilder().setPageToken("next"),
                ListBlocksRequest.newBuilder().setClientIp("2001:db8:77::/48")))
            failure(() -> control(operatorChannel).listBlocks(invalid.setEmployeeId(EMPLOYEE).build()), Status.Code.INVALID_ARGUMENT,
                    "INVALID_REQUEST");
        failure(() -> control(operatorChannel).listBlocks(ListBlocksRequest.getDefaultInstance()), Status.Code.INVALID_ARGUMENT,
                "INVALID_REQUEST");
    }

    @Test void onlyOperatorWorkloadsManageBlocksAndOperatorsCannotRequestDecisions() throws Exception {
        failure(() -> control(authChannel).placeBlock(place(newUser(), BlockEffect.BLOCK_EFFECT_DENY, Duration.ofHours(1))),
                Status.Code.PERMISSION_DENIED, "WORKLOAD_ACCESS_DENIED");
        failure(() -> control(authChannel).listBlocks(ListBlocksRequest.newBuilder().setEmployeeId(EMPLOYEE).build()),
                Status.Code.PERMISSION_DENIED, "WORKLOAD_ACCESS_DENIED");
        failure(() -> stub(operatorChannel).assessAuthenticationRisk(request(USER, "198.51.100.1")), Status.Code.PERMISSION_DENIED,
                "WORKLOAD_ACCESS_DENIED");
        var denied = channel(tls.denied);
        try {
            failure(() -> control(denied).liftBlock(LiftBlockRequest.getDefaultInstance()), Status.Code.PERMISSION_DENIED,
                    "WORKLOAD_ACCESS_DENIED");
        } finally {
            close(denied);
        }
        assertThat(jdbc.queryForObject("SELECT count(*) FROM anti_fraud.risk_blocks", Integer.class)).isZero();
    }

    @Test void shadowRulesRecordWhatWouldChangeWithoutChangingDecisions() {
        double diverged = meters.counter("antifraud.shadow.decisions", "decision", "ALLOW", "shadow_decision", "STEP_UP").count();
        String customer = newUser();
        var first = assess(request(customer, "198.51.100.1"));
        assertThat(column(first, "shadow_decision || '|' || array_to_string(shadow_signals, ',')")).isEqualTo("ALLOW|");

        // Candidate user thresholds 2/4 would step up the second attempt; enforced 3/6 does not.
        var secondRequest = request(customer, "198.51.100.2");
        var second = assess(secondRequest);
        assertThat(second.getDecision()).isEqualTo(ALLOW);
        assertThat(second.getRequiredAssurancePolicy()).isEmpty();
        assertThat(signals(second)).isEmpty();
        assertThat(column(second, "shadow_decision || '|' || array_to_string(shadow_signals, ',')")).isEqualTo("STEP_UP|USER_VELOCITY:STEP_UP");
        assertThat(meters.counter("antifraud.shadow.decisions", "decision", "ALLOW", "shadow_decision", "STEP_UP").count()).isEqualTo(diverged + 1);
        assertThat(assess(secondRequest)).isEqualTo(second);

        // The candidate blocklist is the complete proposed list: it would deny 192.0.2.0/24 and release 203.0.113.0/24.
        var proposed = assess(request(newUser(), "192.0.2.10"));
        assertThat(proposed.getDecision()).isEqualTo(ALLOW);
        assertThat(column(proposed, "shadow_decision || '|' || array_to_string(shadow_signals, ',')")).isEqualTo("DENY|BLOCKED_NETWORK:DENY");
        var configured = assess(request(newUser(), "203.0.113.7"));
        assertThat(configured.getDecision()).isEqualTo(DENY);
        assertThat(column(configured, "shadow_decision")).isEqualTo("ALLOW");
    }

    private PlaceBlockRequest place(String user, BlockEffect effect, Duration lifetime) {
        var request = PlaceBlockRequest.newBuilder().setIdempotencyKey(newUser()).setEmployeeId(EMPLOYEE).setEffect(effect)
                .setExpiresAt(ProtoTime.timestamp(now.get().plus(lifetime))).setCaseReference("FRAUD-2026-0142");
        if (user != null) request.setUserId(user);
        return request.build();
    }

    private List<RiskBlock> list(ListBlocksRequest.Builder request) {
        return control(operatorChannel).listBlocks(request.setEmployeeId(EMPLOYEE).build()).getBlocksList();
    }

    private static List<String> ids(List<RiskBlock> blocks) {
        return blocks.stream().map(RiskBlock::getBlockId).toList();
    }
}
