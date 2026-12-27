package ua.obs.antifraud.domain.review;

/** An analyst's conclusion about a decision. Labels are the ground truth for tuning rules. */
public enum AssessmentLabel {
    LEGITIMATE, SUSPECTED_FRAUD, CONFIRMED_FRAUD
}
