package ua.obs.antifraud.domain.policy;

/** Recorded assessments, read as velocity. */
public interface AttemptHistory {
    /**
     * Counts prior assessments after {@code query.since()}. Callers hold the user and network locks, so the
     * result reflects every assessment committed for those subjects.
     */
    VelocitySnapshot recent(VelocityQuery query);
}
