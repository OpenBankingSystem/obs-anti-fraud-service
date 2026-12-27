package ua.obs.antifraud.domain.block;

import java.util.HexFormat;
import java.util.Locale;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.attempt.AuthenticationAttempt;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.counterparty.CounterpartyFingerprint;
import ua.obs.antifraud.domain.network.IpAddress;
import ua.obs.antifraud.domain.network.IpNetwork;

/** What a block applies to: one customer, every address inside a network, or one counterparty identifier. */
public sealed interface BlockSubject {
    default boolean coversUser(UserId user) {
        return false;
    }

    default boolean coversAddress(IpAddress address) {
        return false;
    }

    default boolean coversCounterparty(CounterpartyFingerprint counterparty) {
        return false;
    }

    default boolean covers(AuthenticationAttempt attempt) {
        return coversUser(attempt.user()) || coversAddress(attempt.clientAddress());
    }

    /** Stable text for fingerprints; never the raw identifier. */
    String describe();

    /** For logs and metrics. */
    String kind();

    record User(UserId user) implements BlockSubject {
        public User {
            if (user == null) throw new InvalidValue("block subject");
        }

        @Override public boolean coversUser(UserId candidate) {
            return user.equals(candidate);
        }

        @Override public String describe() {
            return "user:" + user;
        }

        @Override public String kind() {
            return "user";
        }
    }

    /**
     * Operators may block at most an IPv4 /16 or an IPv6 /32. Anything broader could lock out a whole
     * provider by one mistake and belongs in reviewed deployment configuration instead.
     */
    record Network(IpNetwork network) implements BlockSubject {
        public static final int MIN_IPV4_PREFIX = 16;
        public static final int MIN_IPV6_PREFIX = 32;

        public Network {
            if (network == null || network.prefix() < (network.isIpv4() ? MIN_IPV4_PREFIX : MIN_IPV6_PREFIX)) {
                throw new InvalidValue("block network");
            }
        }

        @Override public boolean coversAddress(IpAddress address) {
            return network.contains(address);
        }

        @Override public String describe() {
            return "network:" + network;
        }

        @Override public String kind() {
            return "network";
        }
    }

    /** A watchlisted account, tax identifier, phone or card, known only by its keyed fingerprint. */
    record Counterparty(CounterpartyFingerprint fingerprint) implements BlockSubject {
        public Counterparty {
            if (fingerprint == null) throw new InvalidValue("block subject");
        }

        @Override public boolean coversCounterparty(CounterpartyFingerprint candidate) {
            return fingerprint.equals(candidate);
        }

        @Override public String describe() {
            return "counterparty:" + fingerprint.kind() + ":" + HexFormat.of().formatHex(fingerprint.digest());
        }

        @Override public String kind() {
            return fingerprint.kind().name().toLowerCase(Locale.ROOT);
        }
    }
}
