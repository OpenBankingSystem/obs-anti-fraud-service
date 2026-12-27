package ua.obs.antifraud.infrastructure.persistence;

import static ua.obs.antifraud.infrastructure.persistence.Rows.instant;
import static ua.obs.antifraud.infrastructure.persistence.Rows.utc;
import static ua.obs.antifraud.infrastructure.persistence.Rows.uuid;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.RequestFingerprint;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.block.Actor;
import ua.obs.antifraud.domain.block.AutomaticTrigger;
import ua.obs.antifraud.domain.block.Block;
import ua.obs.antifraud.domain.block.BlockEffect;
import ua.obs.antifraud.domain.block.BlockId;
import ua.obs.antifraud.domain.block.BlockLift;
import ua.obs.antifraud.domain.block.BlockLookup;
import ua.obs.antifraud.domain.block.BlockOrigin;
import ua.obs.antifraud.domain.block.BlockPage;
import ua.obs.antifraud.domain.block.BlockQuery;
import ua.obs.antifraud.domain.block.BlockRepository;
import ua.obs.antifraud.domain.block.BlockSubject;
import ua.obs.antifraud.domain.block.CaseReference;
import ua.obs.antifraud.domain.block.EmployeeId;
import ua.obs.antifraud.domain.counterparty.CounterpartyFingerprint;
import ua.obs.antifraud.domain.counterparty.IdentifierKind;
import ua.obs.antifraud.domain.network.IpNetwork;

@Repository
class JdbcBlockRepository implements BlockRepository {
    /** Enough to decide any request: DENY sorts first and one matching block already decides the effect. */
    private static final int MAX_ACTIVE_MATCHES = 32;
    private static final String COLUMNS = """
            block_id, user_id, network::text AS network, identifier_kind, identifier_fingerprint, identifier_hint, effect, case_reference,
            placed_by_workload, placed_by_employee, placed_by_policy, idempotency_key, payload_hash, placed_at, expires_at,
            lifted_at, lifted_by_workload, lifted_by_employee, lift_case_reference
            """;
    private final JdbcClient jdbc;

    JdbcBlockRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override public Optional<Block> findByIdempotencyKey(WorkloadIdentity workload, IdempotencyKey key) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM anti_fraud.risk_blocks WHERE placed_by_workload = :workload AND idempotency_key = :key")
                .param("workload", workload.uri()).param("key", key.value()).query((rs, row) -> block(rs)).optional();
    }

    @Override public Optional<Block> lockById(BlockId id) {
        return jdbc.sql("SELECT " + COLUMNS + " FROM anti_fraud.risk_blocks WHERE block_id = :id FOR UPDATE")
                .param("id", id.value()).query((rs, row) -> block(rs)).optional();
    }

    @Override public void add(Block block) {
        var subject = block.subject();
        var counterparty = subject instanceof BlockSubject.Counterparty c ? c.fingerprint() : null;
        var actor = block.origin() instanceof BlockOrigin.Operator operator ? operator.actor() : null;
        jdbc.sql("""
                INSERT INTO anti_fraud.risk_blocks
                    (block_id, user_id, network, identifier_kind, identifier_fingerprint, identifier_hint, effect, case_reference,
                     placed_by_workload, placed_by_employee, placed_by_policy, idempotency_key, payload_hash, placed_at, expires_at)
                VALUES (:id, :user, CAST(:network AS cidr), :kind, :fingerprint, :hint, :effect, :case,
                        :workload, :employee, :policy, :key, :payload, :placed, :expires)
                """).param("id", block.id().value())
                .param("user", subject instanceof BlockSubject.User user ? user.user().value() : null, Types.OTHER)
                .param("network", subject instanceof BlockSubject.Network network ? network.network().toString() : null, Types.VARCHAR)
                .param("kind", counterparty == null ? null : counterparty.kind().name(), Types.VARCHAR)
                .param("fingerprint", counterparty == null ? null : counterparty.digest(), Types.BINARY)
                .param("hint", counterparty == null ? null : counterparty.hint(), Types.VARCHAR)
                .param("effect", block.effect().name()).param("case", block.caseReference().value())
                .param("workload", actor == null ? null : actor.workload().uri(), Types.VARCHAR)
                .param("employee", actor == null ? null : actor.employee().value(), Types.OTHER)
                .param("policy", block.origin() instanceof BlockOrigin.Policy policy ? policy.trigger().name() : null, Types.VARCHAR)
                .param("key", block.idempotencyKey().value()).param("payload", block.fingerprint().digest())
                .param("placed", utc(block.placedAt())).param("expires", utc(block.expiresAt()))
                .update();
    }

    @Override public void recordLift(Block block) {
        var lift = block.lift().orElseThrow();
        // Lift fields are written once; an already lifted row is never overwritten.
        int updated = jdbc.sql("""
                UPDATE anti_fraud.risk_blocks
                   SET lifted_at = :at, lifted_by_workload = :workload, lifted_by_employee = :employee, lift_case_reference = :case
                 WHERE block_id = :id AND lifted_at IS NULL
                """).param("at", utc(lift.at())).param("workload", lift.by().workload().uri()).param("employee", lift.by().employee().value())
                .param("case", lift.caseReference().value()).param("id", block.id().value()).update();
        if (updated != 1) throw new IllegalStateException("Block lift was not recorded");
    }

    @Override public List<Block> activeFor(BlockLookup lookup, Instant at) {
        return activeFor(lookup, at, MAX_ACTIVE_MATCHES);
    }

    @Override public boolean preventsDispatch(BlockLookup lookup, Instant at, List<BlockId> reviewed) {
        // One more than the number of exemptions means a new block cannot hide behind a full page of old ones.
        return activeFor(lookup, at, reviewed.size() + 1).stream()
                .anyMatch(block -> block.effect() == BlockEffect.DENY || !reviewed.contains(block.id()));
    }

    private List<Block> activeFor(BlockLookup lookup, Instant at, int limit) {
        var subjects = new ArrayList<String>();
        if (lookup.user() != null) subjects.add("user_id = :user");
        if (lookup.address() != null) subjects.add("network >>= CAST(:ip AS inet)");
        var fingerprints = lookup.counterparties().stream().map(CounterpartyFingerprint::digest).toList();
        for (int i = 0; i < fingerprints.size(); i++) subjects.add("identifier_fingerprint = :fingerprint" + i);
        if (subjects.isEmpty()) return List.of();
        var sql = jdbc.sql("SELECT " + COLUMNS + " FROM anti_fraud.risk_blocks WHERE lifted_at IS NULL AND expires_at > :at AND ("
                + String.join(" OR ", subjects) + ") ORDER BY effect = 'DENY' DESC, block_id LIMIT :limit")
                .param("at", utc(at)).param("limit", limit);
        if (lookup.user() != null) sql = sql.param("user", lookup.user().value());
        if (lookup.address() != null) sql = sql.param("ip", lookup.address().toString());
        for (int i = 0; i < fingerprints.size(); i++) sql = sql.param("fingerprint" + i, fingerprints.get(i));
        // A digest match still needs the same kind: an account and a phone never share a canonical form, but be explicit.
        return sql.query((rs, row) -> block(rs)).list().stream().filter(block -> block.appliesTo(lookup, at)).toList();
    }

    @Override public BlockPage list(BlockQuery query, Instant now) {
        var conditions = new ArrayList<String>();
        if (query.user() != null) conditions.add("user_id = :user");
        if (query.address() != null) conditions.add("network >>= CAST(:ip AS inet)");
        if (query.counterparty() != null) conditions.add("identifier_fingerprint = :fingerprint AND identifier_kind = :kind");
        if (!query.includeInactive()) conditions.add("lifted_at IS NULL AND expires_at > :now");
        if (query.after() != null) conditions.add("block_id < :after");
        var sql = jdbc.sql("SELECT " + COLUMNS + " FROM anti_fraud.risk_blocks"
                + (conditions.isEmpty() ? "" : " WHERE " + String.join(" AND ", conditions))
                + " ORDER BY block_id DESC LIMIT :limit").param("limit", query.pageSize() + 1);
        if (query.user() != null) sql = sql.param("user", query.user().value());
        if (query.address() != null) sql = sql.param("ip", query.address().toString());
        if (query.counterparty() != null) {
            sql = sql.param("fingerprint", query.counterparty().digest()).param("kind", query.counterparty().kind().name());
        }
        if (!query.includeInactive()) sql = sql.param("now", utc(now));
        if (query.after() != null) sql = sql.param("after", query.after().value());
        var found = sql.query((rs, row) -> block(rs)).list();
        if (found.size() <= query.pageSize()) return new BlockPage(found, Optional.empty());
        var page = found.subList(0, query.pageSize());
        return new BlockPage(page, Optional.of(page.getLast().id()));
    }

    private static Block block(ResultSet rs) throws SQLException {
        var user = uuid(rs, "user_id");
        var network = rs.getString("network");
        BlockSubject subject = user != null ? new BlockSubject.User(new UserId(user))
                : network != null ? new BlockSubject.Network(IpNetwork.parse(network))
                : new BlockSubject.Counterparty(Rows.fingerprint(rs, IdentifierKind.valueOf(rs.getString("identifier_kind")),
                        "identifier_fingerprint", "identifier_hint"));
        String policy = rs.getString("placed_by_policy");
        BlockOrigin origin = policy != null ? new BlockOrigin.Policy(AutomaticTrigger.valueOf(policy))
                : new BlockOrigin.Operator(new Actor(new WorkloadIdentity(rs.getString("placed_by_workload")),
                        new EmployeeId(uuid(rs, "placed_by_employee"))));
        var liftedAt = instant(rs, "lifted_at");
        var lift = liftedAt == null ? null : new BlockLift(new Actor(new WorkloadIdentity(rs.getString("lifted_by_workload")),
                new EmployeeId(uuid(rs, "lifted_by_employee"))), liftedAt, new CaseReference(rs.getString("lift_case_reference")));
        return Block.restore(new BlockId(uuid(rs, "block_id")), subject, BlockEffect.valueOf(rs.getString("effect")),
                new CaseReference(rs.getString("case_reference")), origin, new IdempotencyKey(rs.getString("idempotency_key")),
                new RequestFingerprint(rs.getBytes("payload_hash")), instant(rs, "placed_at"), instant(rs, "expires_at"), lift);
    }
}
