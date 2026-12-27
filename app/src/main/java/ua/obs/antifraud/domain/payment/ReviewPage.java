package ua.obs.antifraud.domain.payment;

import java.util.List;
import java.util.Optional;

public record ReviewPage(List<PaymentAssessment> assessments, Optional<PaymentAssessmentId> next) {
    public ReviewPage {
        assessments = List.copyOf(assessments);
    }
}
