package ua.obs.antifraud.domain.payment;

import ua.obs.antifraud.domain.InvalidValue;

/** Held payments, oldest first so the most urgent deadline is on top; closed ones only on request. */
public record ReviewQuery(boolean includeClosed, int pageSize, PaymentAssessmentId after) {
    public static final int DEFAULT_PAGE_SIZE = 50;
    public static final int MAX_PAGE_SIZE = 100;

    public ReviewQuery {
        if (pageSize < 1 || pageSize > MAX_PAGE_SIZE) throw new InvalidValue("review query");
    }
}
