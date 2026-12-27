package ua.obs.antifraud.interfaces.grpc;

import ua.obs.antifraud.api.v1.AssessAuthenticationRiskRequest;
import ua.obs.antifraud.api.v1.AssessAuthenticationRiskResponse;
import ua.obs.antifraud.api.v1.AuthenticationRiskDecision;
import ua.obs.antifraud.api.v1.ReportAuthenticationOutcomeRequest;
import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.assessment.AssessmentRequest;
import ua.obs.antifraud.domain.assessment.DecisionId;
import ua.obs.antifraud.domain.assessment.RiskAssessment;
import ua.obs.antifraud.domain.attempt.AttemptId;
import ua.obs.antifraud.domain.attempt.AuthenticationAttempt;
import ua.obs.antifraud.domain.attempt.ClientApplicationId;
import ua.obs.antifraud.domain.attempt.UntrustedSignals;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.network.IpAddress;
import ua.obs.antifraud.domain.outcome.AuthenticationOutcomeType;
import ua.obs.antifraud.domain.outcome.OutcomeReport;
import ua.obs.antifraud.domain.policy.RiskDecision;

/** Anti-corruption layer between the obs.antifraud.v1 wire contract and the domain model. */
final class AssessmentMessages {
    private AssessmentMessages() { }

    static AssessmentRequest toDomain(WorkloadIdentity caller, AssessAuthenticationRiskRequest request) {
        if (!request.hasAttemptedAt()) throw new InvalidValue("attempt time");
        var attempt = new AuthenticationAttempt(UserId.parse(request.getUserId()), AttemptId.parse(request.getAuthenticationAttemptId()),
                ProtoTime.instant(request.getAttemptedAt()), IpAddress.parse(request.getClientIp()),
                new ClientApplicationId(request.getClientApplicationId()),
                new UntrustedSignals(request.getDeviceReference(), request.getUserAgent()));
        return new AssessmentRequest(caller, new IdempotencyKey(request.getIdempotencyKey()), attempt);
    }

    static OutcomeReport toReport(WorkloadIdentity caller, ReportAuthenticationOutcomeRequest request) {
        if (!request.hasOccurredAt()) throw new InvalidValue("outcome time");
        var type = switch (request.getOutcome()) {
            case AUTHENTICATION_OUTCOME_SECOND_FACTOR_VERIFIED -> AuthenticationOutcomeType.SECOND_FACTOR_VERIFIED;
            case AUTHENTICATION_OUTCOME_SECOND_FACTOR_REJECTED -> AuthenticationOutcomeType.SECOND_FACTOR_REJECTED;
            case AUTHENTICATION_OUTCOME_SECOND_FACTOR_EXHAUSTED -> AuthenticationOutcomeType.SECOND_FACTOR_EXHAUSTED;
            case AUTHENTICATION_OUTCOME_UNSPECIFIED, UNRECOGNIZED -> throw new InvalidValue("authentication outcome");
        };
        return new OutcomeReport(caller, new IdempotencyKey(request.getIdempotencyKey()), DecisionId.parse(request.getDecisionId()),
                UserId.parse(request.getUserId()), AttemptId.parse(request.getAuthenticationAttemptId()), type,
                ProtoTime.instant(request.getOccurredAt()));
    }

    static AssessAuthenticationRiskResponse toResponse(RiskAssessment assessment) {
        var verdict = assessment.verdict();
        var response = AssessAuthenticationRiskResponse.newBuilder().setDecisionId(assessment.id().toString())
                .setUserId(assessment.user().toString()).setAuthenticationAttemptId(assessment.attempt().toString())
                .setDecision(wire(verdict.decision())).setValidUntil(ProtoTime.timestamp(assessment.validUntil()))
                .setReasonCode(verdict.reason().name());
        verdict.assurance().ifPresent(policy -> response.setRequiredAssurancePolicy(policy.id()));
        return response.build();
    }

    private static AuthenticationRiskDecision wire(RiskDecision decision) {
        return switch (decision) {
            case ALLOW -> AuthenticationRiskDecision.AUTHENTICATION_RISK_DECISION_ALLOW;
            case STEP_UP -> AuthenticationRiskDecision.AUTHENTICATION_RISK_DECISION_STEP_UP;
            case DENY -> AuthenticationRiskDecision.AUTHENTICATION_RISK_DECISION_DENY;
        };
    }
}
