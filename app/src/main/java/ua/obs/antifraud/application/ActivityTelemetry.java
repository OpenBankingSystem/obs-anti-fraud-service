package ua.obs.antifraud.application;

import ua.obs.antifraud.domain.block.Block;
import ua.obs.antifraud.domain.outcome.AuthenticationOutcomeType;
import ua.obs.antifraud.domain.payment.PaymentAssessment;
import ua.obs.antifraud.domain.review.ReviewResolution;
import ua.obs.antifraud.domain.security.SecurityEventType;

/** Operational counters for the feedback loops; implementations must not record personal or payment data. */
public interface ActivityTelemetry {
    void outcomeRecorded(AuthenticationOutcomeType type);

    void securityEventRecorded(SecurityEventType type);

    void paymentAssessed(PaymentAssessment assessment);

    void reviewResolved(ReviewResolution resolution);

    void protectionTriggered(Block block);
}
