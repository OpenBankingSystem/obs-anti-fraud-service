package ua.obs.antifraud.domain.review;

import java.time.Instant;
import ua.obs.antifraud.domain.InvalidValue;
import ua.obs.antifraud.domain.block.Actor;
import ua.obs.antifraud.domain.block.CaseReference;

/** An analyst's resolution of a held payment. Releasing a payment labelled as fraud is contradictory and refused. */
public record ReviewResolution(Actor actor, ReviewOutcome outcome, AssessmentLabel label, CaseReference caseReference, Instant at) {
    public ReviewResolution {
        if (actor == null || outcome == null || label == null || caseReference == null || at == null
                || (outcome == ReviewOutcome.RELEASE && label != AssessmentLabel.LEGITIMATE)) {
            throw new InvalidValue("review resolution");
        }
    }
}
