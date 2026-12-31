package ua.obs.antifraud.interfaces.grpc;

import java.time.Instant;
import ua.obs.antifraud.api.v1.AssessPaymentRiskRequest;
import ua.obs.antifraud.api.v1.CheckPaymentDispatchRequest;
import ua.obs.antifraud.api.v1.PaymentRiskAssessment;
import ua.obs.antifraud.api.v1.PaymentRiskDecision;
import ua.obs.antifraud.api.v1.PaymentRiskStatus;
import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.counterparty.CounterpartyIdentifier;
import ua.obs.antifraud.domain.counterparty.IdentifierKind;
import ua.obs.antifraud.domain.payment.ClientId;
import ua.obs.antifraud.domain.payment.Money;
import ua.obs.antifraud.domain.payment.PaymentAssessment;
import ua.obs.antifraud.domain.payment.PaymentAssessmentId;
import ua.obs.antifraud.domain.payment.PaymentAssessmentRequest;
import ua.obs.antifraud.domain.payment.PaymentDispatchRequest;
import ua.obs.antifraud.domain.payment.PaymentId;
import ua.obs.antifraud.domain.payment.PaymentInstruction;

/** Wire mapping for PaymentRiskService. Beneficiary identifiers are parsed for format only and never echoed. */
final class PaymentMessages {
    private PaymentMessages() { }

    static PaymentAssessmentRequest toDomain(WorkloadIdentity caller, AssessPaymentRiskRequest request) {
        if (!request.hasRequestedAt()) throw new InvalidValue("payment request time");
        var instruction = new PaymentInstruction(ClientId.parse(request.getClientId()), UserId.parse(request.getUserId()),
                PaymentId.parse(request.getPaymentId()), request.getPaymentRevision(), request.getContentHash(),
                ProtoTime.instant(request.getRequestedAt()), Money.requested(request.getAmountMinor(), request.getCurrency()), request.getPaymentType(),
                optional(IdentifierKind.ACCOUNT, request.getBeneficiaryAccount()), optional(IdentifierKind.TAX_ID, request.getBeneficiaryTaxId()));
        return new PaymentAssessmentRequest(caller, new IdempotencyKey(request.getIdempotencyKey()), instruction);
    }

    static PaymentDispatchRequest toDomain(WorkloadIdentity caller, CheckPaymentDispatchRequest request) {
        return new PaymentDispatchRequest(caller, request.getAssessmentId().isEmpty() ? null : PaymentAssessmentId.parse(request.getAssessmentId()),
                ClientId.parse(request.getClientId()), PaymentId.parse(request.getPaymentId()), request.getContentHash(),
                optional(IdentifierKind.ACCOUNT, request.getBeneficiaryAccount()), optional(IdentifierKind.TAX_ID, request.getBeneficiaryTaxId()));
    }

    private static CounterpartyIdentifier optional(IdentifierKind kind, String value) {
        return value.isEmpty() ? null : CounterpartyIdentifier.parse(kind, value, false);
    }

    static PaymentRiskAssessment toMessage(PaymentAssessment assessment, Instant now) {
        var message = PaymentRiskAssessment.newBuilder().setAssessmentId(assessment.id().toString())
                .setPaymentId(assessment.payment().toString()).setPaymentRevision(assessment.revision())
                .setDecision(switch (assessment.verdict().decision()) {
                    case ALLOW -> PaymentRiskDecision.PAYMENT_RISK_DECISION_ALLOW;
                    case HOLD -> PaymentRiskDecision.PAYMENT_RISK_DECISION_HOLD;
                    case DENY -> PaymentRiskDecision.PAYMENT_RISK_DECISION_DENY;
                })
                .setStatus(switch (assessment.statusAt(now)) {
                    case CLEARED -> PaymentRiskStatus.PAYMENT_RISK_STATUS_CLEARED;
                    case PENDING_REVIEW -> PaymentRiskStatus.PAYMENT_RISK_STATUS_PENDING_REVIEW;
                    case RELEASED -> PaymentRiskStatus.PAYMENT_RISK_STATUS_RELEASED;
                    case REJECTED -> PaymentRiskStatus.PAYMENT_RISK_STATUS_REJECTED;
                    case EXPIRED -> PaymentRiskStatus.PAYMENT_RISK_STATUS_EXPIRED;
                })
                .setReasonCode(assessment.verdict().reason().name()).setAssessedAt(ProtoTime.timestamp(assessment.assessedAt()));
        assessment.reviewDeadline().ifPresent(deadline -> message.setReviewDeadline(ProtoTime.timestamp(deadline)));
        return message.build();
    }
}
