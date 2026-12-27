package ua.obs.antifraud.interfaces.grpc;

import io.grpc.stub.StreamObserver;
import org.springframework.stereotype.Service;
import ua.obs.antifraud.api.v1.AssessPaymentRiskRequest;
import ua.obs.antifraud.api.v1.CheckPaymentDispatchRequest;
import ua.obs.antifraud.api.v1.GetPaymentRiskAssessmentRequest;
import ua.obs.antifraud.api.v1.PaymentDispatchDecision;
import ua.obs.antifraud.api.v1.PaymentRiskAssessment;
import ua.obs.antifraud.api.v1.PaymentRiskServiceGrpc;
import ua.obs.antifraud.application.AssessPaymentRisk;
import ua.obs.antifraud.domain.payment.PaymentAssessmentId;

@Service
class PaymentRiskGrpcService extends PaymentRiskServiceGrpc.PaymentRiskServiceImplBase {
    private final AssessPaymentRisk assessPaymentRisk;

    PaymentRiskGrpcService(AssessPaymentRisk assessPaymentRisk) {
        this.assessPaymentRisk = assessPaymentRisk;
    }

    @Override public void assessPaymentRisk(AssessPaymentRiskRequest request, StreamObserver<PaymentRiskAssessment> observer) {
        Calls.respond(observer, caller -> PaymentMessages.toMessage(assessPaymentRisk.assess(PaymentMessages.toDomain(caller, request)),
                assessPaymentRisk.now()));
    }

    @Override public void checkPaymentDispatch(CheckPaymentDispatchRequest request, StreamObserver<PaymentDispatchDecision> observer) {
        Calls.respond(observer, caller -> {
            var input = PaymentMessages.toDomain(caller, request);
            var decision = assessPaymentRisk.checkDispatch(input);
            return PaymentDispatchDecision.newBuilder().setAssessmentId(decision.assessmentId().toString())
                    .setClientId(input.client().toString()).setPaymentId(input.payment().toString()).setContentHash(input.contentHash())
                    .setCheckedAt(ProtoTime.timestamp(decision.checkedAt())).setAllowed(decision.allowed()).build();
        });
    }

    @Override public void getPaymentRiskAssessment(GetPaymentRiskAssessmentRequest request, StreamObserver<PaymentRiskAssessment> observer) {
        Calls.respond(observer, caller -> PaymentMessages.toMessage(
                assessPaymentRisk.get(caller, PaymentAssessmentId.parse(request.getAssessmentId())), assessPaymentRisk.now()));
    }
}
