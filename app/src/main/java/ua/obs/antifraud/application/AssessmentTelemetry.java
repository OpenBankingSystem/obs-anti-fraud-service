package ua.obs.antifraud.application;

import ua.obs.antifraud.domain.assessment.AssessmentRejected;
import ua.obs.antifraud.domain.assessment.RiskAssessment;

/** Operational counters only: implementations must not record user, attempt, address or device data. */
public interface AssessmentTelemetry {
    /** A new decision was committed, including what any shadow rules found. Replays are not reported again. */
    void issued(RiskAssessment assessment);

    void rejected(AssessmentRejected rejection);
}
