package ua.obs.antifraud.domain.outcome;

/** What happened after a risk decision, as reported by the authentication workload. */
public enum AuthenticationOutcomeType {
    /** The second factor was verified and a session was issued. */
    SECOND_FACTOR_VERIFIED,
    /** A wrong second-factor proof was presented; the attempt may continue. */
    SECOND_FACTOR_REJECTED,
    /** Second-factor attempts were exhausted; the attempt ended. */
    SECOND_FACTOR_EXHAUSTED;

    public boolean isFailure() {
        return this != SECOND_FACTOR_VERIFIED;
    }
}
