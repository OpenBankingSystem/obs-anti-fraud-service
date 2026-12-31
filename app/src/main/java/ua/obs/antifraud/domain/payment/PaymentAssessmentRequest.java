package ua.obs.antifraud.domain.payment;

import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.RequestFingerprint;
import ua.obs.antifraud.domain.WorkloadIdentity;

public record PaymentAssessmentRequest(WorkloadIdentity caller, IdempotencyKey idempotencyKey, PaymentInstruction instruction) {
    public PaymentAssessmentRequest {
        if (caller == null || idempotencyKey == null || instruction == null) throw new InvalidValue("payment assessment request");
    }

    /** The same request in the notation of an earlier assessment, so that a retry across the change of codes is still a retry. */
    public PaymentAssessmentRequest asRecorded(Money recorded) {
        var i = instruction;
        return !recorded.sameAs(i.amount()) ? this : new PaymentAssessmentRequest(caller, idempotencyKey, new PaymentInstruction(i.client(),
                i.submitter(), i.payment(), i.revision(), i.contentHash(), i.requestedAt(), recorded, i.paymentType(), i.beneficiaryAccount(), i.beneficiaryTaxId()));
    }

    /** The request time is left out: a submit repeated after a lost reply is the same request at a later moment. */
    public RequestFingerprint fingerprint() {
        var i = instruction;
        return RequestFingerprint.of("obs.antifraud.payment-assessment.v2", idempotencyKey.value(), i.client().toString(),
                i.submitter().toString(), i.payment().toString(), Long.toString(i.revision()), i.contentHash(),
                Long.toString(i.amount().amountMinor()),
                i.amount().currency(), i.paymentType(), i.beneficiaryAccount() == null ? "" : i.beneficiaryAccount().canonical(),
                i.beneficiaryTaxId() == null ? "" : i.beneficiaryTaxId().canonical());
    }
}
