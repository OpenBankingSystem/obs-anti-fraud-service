package ua.obs.antifraud.domain.attempt;

import ua.obs.antifraud.domain.BoundedText;

/** The first-party client the customer used, as asserted by the calling workload. */
public record ClientApplicationId(String value) {
    public ClientApplicationId {
        BoundedText.required(value, 128, "client application");
    }
}
