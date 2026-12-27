package ua.obs.antifraud.domain.payment;

import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.WorkloadIdentity;
import ua.obs.antifraud.domain.counterparty.CounterpartyIdentifier;

/** An explicit assessment is mandatory for new dispatches. Legacy queue entries may lack the ID. */
public record PaymentDispatchRequest(WorkloadIdentity caller, PaymentAssessmentId assessmentId, ClientId client,
        PaymentId payment, String contentHash, CounterpartyIdentifier account, CounterpartyIdentifier taxId) {
    public PaymentDispatchRequest {
        if (caller == null || client == null || payment == null || !PaymentInstruction.validContentHash(contentHash))
            throw new InvalidValue("payment dispatch request");
    }

    /** Bind the immutable submitter, revision and original request key without storing clear identifiers. */
    public boolean matches(PaymentAssessment assessment) {
        if (!caller.equals(assessment.caller()) || !client.equals(assessment.client()) || !payment.equals(assessment.payment())
                || assessmentId != null && !assessmentId.equals(assessment.id())) return false;
        var original = new PaymentInstruction(client, assessment.submitter(), payment, assessment.revision(), contentHash,
                assessment.assessedAt(), assessment.amount(), assessment.paymentType(), account, taxId);
        return assessment.fingerprint().equals(new PaymentAssessmentRequest(caller, assessment.idempotencyKey(), original).fingerprint());
    }

    @Override public String toString() { return "PaymentDispatchRequest[redacted]"; }
}
