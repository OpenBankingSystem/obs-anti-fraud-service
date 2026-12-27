package ua.obs.antifraud.domain.block;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.RequestFingerprint;
import ua.obs.antifraud.domain.attempt.AuthenticationAttempt;

/**
 * Aggregate root: an operator-imposed restriction on a customer or network. Every block expires; it can be
 * lifted early, but it is never edited or deleted, so it remains the audit record of the action.
 */
public final class Block {
    public static final Duration MAX_DURATION = Duration.ofDays(90);

    private final BlockId id;
    private final BlockSubject subject;
    private final BlockEffect effect;
    private final CaseReference caseReference;
    private final BlockOrigin origin;
    private final IdempotencyKey idempotencyKey;
    private final RequestFingerprint fingerprint;
    private final Instant placedAt;
    private final Instant expiresAt;
    private final BlockLift lift;

    private Block(BlockId id, BlockSubject subject, BlockEffect effect, CaseReference caseReference, BlockOrigin origin,
            IdempotencyKey idempotencyKey, RequestFingerprint fingerprint, Instant placedAt, Instant expiresAt, BlockLift lift) {
        if (id == null || subject == null || effect == null || caseReference == null || origin == null || idempotencyKey == null
                || fingerprint == null || placedAt == null || expiresAt == null || !expiresAt.isAfter(placedAt)
                || (lift != null && lift.at().isBefore(placedAt))) {
            throw new InvalidValue("block");
        }
        this.id = id;
        this.subject = subject;
        this.effect = effect;
        this.caseReference = caseReference;
        this.origin = origin;
        this.idempotencyKey = idempotencyKey;
        this.fingerprint = fingerprint;
        this.placedAt = placedAt;
        this.expiresAt = expiresAt;
        this.lift = lift;
    }

    /** Takes effect immediately and must expire within {@link #MAX_DURATION}: no block is forgotten forever. */
    public static Block place(BlockId id, BlockPlacement placement, Instant now) {
        requireLifetime(placement.expiresAt(), now);
        return new Block(id, placement.subject(), placement.effect(), placement.caseReference(), new BlockOrigin.Operator(placement.placedBy()),
                placement.idempotencyKey(), placement.fingerprint(), now, placement.expiresAt(), null);
    }

    /** A block placed by a protection policy. It obeys the same lifetime limit and is lifted by operators. */
    public static Block placeAutomatically(BlockId id, AutomaticBlock automatic, Instant now) {
        requireLifetime(automatic.expiresAt(), now);
        return new Block(id, automatic.subject(), automatic.effect(), automatic.caseReference(), new BlockOrigin.Policy(automatic.trigger()),
                automatic.idempotencyKey(), automatic.fingerprint(), now, automatic.expiresAt(), null);
    }

    public static Block restore(BlockId id, BlockSubject subject, BlockEffect effect, CaseReference caseReference, BlockOrigin origin,
            IdempotencyKey idempotencyKey, RequestFingerprint fingerprint, Instant placedAt, Instant expiresAt, BlockLift lift) {
        return new Block(id, subject, effect, caseReference, origin, idempotencyKey, fingerprint, placedAt, expiresAt, lift);
    }

    private static void requireLifetime(Instant expiresAt, Instant now) {
        if (!expiresAt.isAfter(now) || expiresAt.isAfter(now.plus(MAX_DURATION))) throw new InvalidValue("block expiry");
    }

    /** Returns this block, in its current state, for an identical retried placement. */
    public Block replay(RequestFingerprint retried) {
        if (!fingerprint.equals(retried)) throw new BlockRejected.IdempotencyConflict();
        return this;
    }

    /** Ends an active block. Lifting is idempotent, and an expired block is already inert, so both return unchanged. */
    public Block lift(Actor by, CaseReference reason, Instant now) {
        if (statusAt(now) != BlockStatus.ACTIVE) return this;
        Instant at = now.isBefore(placedAt) ? placedAt : now;
        return new Block(id, subject, effect, caseReference, origin, idempotencyKey, fingerprint, placedAt, expiresAt,
                new BlockLift(by, at, reason));
    }

    public BlockStatus statusAt(Instant at) {
        if (lift != null) return BlockStatus.LIFTED;
        return at.isBefore(expiresAt) ? BlockStatus.ACTIVE : BlockStatus.EXPIRED;
    }

    public boolean appliesTo(AuthenticationAttempt attempt, Instant at) {
        return statusAt(at) == BlockStatus.ACTIVE && subject.covers(attempt);
    }

    public boolean appliesTo(BlockLookup lookup, Instant at) {
        return statusAt(at) == BlockStatus.ACTIVE && lookup.matches(subject);
    }

    public BlockId id() { return id; }
    public BlockSubject subject() { return subject; }
    public BlockEffect effect() { return effect; }
    public CaseReference caseReference() { return caseReference; }
    public BlockOrigin origin() { return origin; }
    public IdempotencyKey idempotencyKey() { return idempotencyKey; }
    public RequestFingerprint fingerprint() { return fingerprint; }
    public Instant placedAt() { return placedAt; }
    public Instant expiresAt() { return expiresAt; }
    public Optional<BlockLift> lift() { return Optional.ofNullable(lift); }
}
