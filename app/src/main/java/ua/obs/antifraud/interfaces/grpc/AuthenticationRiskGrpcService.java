package ua.obs.antifraud.interfaces.grpc;

import io.grpc.stub.StreamObserver;
import org.springframework.stereotype.Service;
import ua.obs.antifraud.api.v1.AssessAuthenticationRiskRequest;
import ua.obs.antifraud.api.v1.AssessAuthenticationRiskResponse;
import ua.obs.antifraud.api.v1.AuthenticationRiskServiceGrpc;
import ua.obs.antifraud.api.v1.ReportAuthenticationOutcomeRequest;
import ua.obs.antifraud.api.v1.ReportAuthenticationOutcomeResponse;
import ua.obs.antifraud.application.AssessAuthenticationRisk;
import ua.obs.antifraud.application.ReportAuthenticationOutcome;

@Service
class AuthenticationRiskGrpcService extends AuthenticationRiskServiceGrpc.AuthenticationRiskServiceImplBase {
    private final AssessAuthenticationRisk assessAuthenticationRisk;
    private final ReportAuthenticationOutcome reportAuthenticationOutcome;

    AuthenticationRiskGrpcService(AssessAuthenticationRisk assessAuthenticationRisk, ReportAuthenticationOutcome reportAuthenticationOutcome) {
        this.assessAuthenticationRisk = assessAuthenticationRisk;
        this.reportAuthenticationOutcome = reportAuthenticationOutcome;
    }

    @Override public void assessAuthenticationRisk(AssessAuthenticationRiskRequest request,
            StreamObserver<AssessAuthenticationRiskResponse> observer) {
        Calls.respond(observer, caller -> AssessmentMessages.toResponse(assessAuthenticationRisk.assess(AssessmentMessages.toDomain(caller, request))));
    }

    @Override public void reportAuthenticationOutcome(ReportAuthenticationOutcomeRequest request,
            StreamObserver<ReportAuthenticationOutcomeResponse> observer) {
        Calls.respond(observer, caller -> {
            var receipt = reportAuthenticationOutcome.report(AssessmentMessages.toReport(caller, request));
            var response = ReportAuthenticationOutcomeResponse.newBuilder();
            receipt.protectionBlock().ifPresent(block -> response.setProtectionBlockId(block.toString()));
            return response.build();
        });
    }
}
