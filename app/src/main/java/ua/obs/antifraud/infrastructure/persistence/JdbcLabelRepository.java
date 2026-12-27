package ua.obs.antifraud.infrastructure.persistence;

import org.springframework.stereotype.Repository;
import ua.obs.antifraud.domain.review.LabelRecord;
import ua.obs.antifraud.domain.review.LabelRepository;

/** Spring Data JDBC adapter: labels are append-only rows whose identity the database assigns. */
@Repository
class JdbcLabelRepository implements LabelRepository {
    private final LabelRows rows;

    JdbcLabelRepository(LabelRows rows) {
        this.rows = rows;
    }

    @Override public void add(LabelRecord label) {
        rows.save(new LabelRows.Row(null, label.kind().name(), label.assessmentId(), label.label().name(), label.actor().workload().uri(),
                label.actor().employee().value(), label.caseReference().value(), label.at()));
    }
}
