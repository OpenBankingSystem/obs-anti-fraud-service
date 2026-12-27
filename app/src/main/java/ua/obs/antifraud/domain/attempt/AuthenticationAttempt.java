package ua.obs.antifraud.domain.attempt;

import java.time.Duration;
import java.time.Instant;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.network.IpAddress;
import ua.obs.antifraud.domain.network.IpNetwork;

/** One login attempt, already past Auth's password check, as described by the calling workload. */
public record AuthenticationAttempt(UserId user, AttemptId id, Instant attemptedAt, IpAddress clientAddress,
        ClientApplicationId application, UntrustedSignals signals) {
    static final Duration MAX_AGE = Duration.ofSeconds(30);
    static final Duration MAX_CLOCK_SKEW = Duration.ofSeconds(5);

    public AuthenticationAttempt {
        if (user == null || id == null || attemptedAt == null || clientAddress == null || application == null || signals == null) {
            throw new InvalidValue("authentication attempt");
        }
        if (!clientAddress.canOriginateConnections()) throw new InvalidValue("client address");
    }

    /** The network that velocity is counted against. */
    public IpNetwork network() {
        return clientAddress.velocityNetwork();
    }

    /** Stale or future-dated attempts cannot consume counters; the server clock decides. */
    public boolean isFreshAt(Instant now) {
        return !attemptedAt.isBefore(now.minus(MAX_AGE)) && !attemptedAt.isAfter(now.plus(MAX_CLOCK_SKEW));
    }
}
