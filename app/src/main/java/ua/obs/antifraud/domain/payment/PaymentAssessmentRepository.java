package ua.obs.antifraud.domain.payment;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import ua.obs.antifraud.domain.IdempotencyKey;
import ua.obs.antifraud.domain.WorkloadIdentity;

public interface PaymentAssessmentRepository {
    Optional<PaymentAssessment> findByIdempotencyKey(WorkloadIdentity caller, IdempotencyKey key);

    Optional<PaymentAssessment> findById(PaymentAssessmentId id);

    /** All revisions, including rejected ones. Legacy dispatch must establish a unique match before testing approval. */
    List<PaymentAssessment> forPayment(WorkloadIdentity caller, ClientId client, PaymentId payment);

    /** Loads the assessment and locks it until the surrounding transaction ends. */
    Optional<PaymentAssessment> lockById(PaymentAssessmentId id);

    boolean existsForRevision(WorkloadIdentity caller, PaymentId payment, long revision);

    void add(PaymentAssessment assessment);

    void recordResolution(PaymentAssessment assessment);

    ReviewPage reviews(ReviewQuery query, Instant now);
}
