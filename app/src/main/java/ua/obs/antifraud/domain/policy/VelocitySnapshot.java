package ua.obs.antifraud.domain.policy;

import ua.obs.antifraud.domain.InvalidValue;

/**
 * Recent activity around an attempt inside the policy window, including the attempt itself. Counts are
 * capped at the denial thresholds, so they are exact below denial and "at least" above it.
 */
public record VelocitySnapshot(int userAttempts, int networkAttempts, int networkAccounts) {
    public VelocitySnapshot {
        if (userAttempts < 1 || networkAttempts < 1 || networkAccounts < 1 || networkAccounts > networkAttempts) {
            throw new InvalidValue("velocity snapshot");
        }
    }

    /** Adds the attempt being assessed to what the history recorded before it. */
    public static VelocitySnapshot including(int priorUserAttempts, int priorNetworkAttempts, int otherAccountsOnNetwork) {
        return new VelocitySnapshot(priorUserAttempts + 1, priorNetworkAttempts + 1, otherAccountsOnNetwork + 1);
    }
}
