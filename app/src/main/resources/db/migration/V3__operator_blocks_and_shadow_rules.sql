-- Operator blocks: time-limited restrictions on one customer or one network, placed and lifted by
-- authenticated operator workloads on behalf of an employee. Rows are never updated except to record a
-- single lift, and never deleted by the service, so each row is also the audit record of the action.
CREATE TABLE anti_fraud.risk_blocks (
    block_id uuid PRIMARY KEY,
    user_id uuid,
    network cidr,
    effect varchar(16) NOT NULL CHECK (effect IN ('STEP_UP', 'DENY')),
    case_reference varchar(128) NOT NULL,
    placed_by_workload varchar(512) NOT NULL,
    placed_by_employee uuid NOT NULL,
    idempotency_key varchar(128) NOT NULL,
    payload_hash bytea NOT NULL CHECK (octet_length(payload_hash) = 32),
    placed_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    lifted_at timestamptz,
    lifted_by_workload varchar(512),
    lifted_by_employee uuid,
    lift_case_reference varchar(128),
    UNIQUE (placed_by_workload, idempotency_key),
    CONSTRAINT risk_blocks_one_subject CHECK ((user_id IS NULL) <> (network IS NULL)),
    CONSTRAINT risk_blocks_network_scope CHECK (network IS NULL OR masklen(network) >= CASE family(network) WHEN 4 THEN 16 ELSE 32 END),
    CONSTRAINT risk_blocks_bounded_life CHECK (expires_at > placed_at AND expires_at <= placed_at + INTERVAL '90 days'),
    CONSTRAINT risk_blocks_complete_lift CHECK (
        (lifted_at IS NULL) = (lifted_by_workload IS NULL)
        AND (lifted_at IS NULL) = (lifted_by_employee IS NULL)
        AND (lifted_at IS NULL) = (lift_case_reference IS NULL)
        AND (lifted_at IS NULL OR lifted_at >= placed_at))
);
-- Assessment-time lookups touch only unlifted rows.
CREATE INDEX risk_blocks_active_user_idx ON anti_fraud.risk_blocks (user_id, expires_at)
    WHERE user_id IS NOT NULL AND lifted_at IS NULL;
CREATE INDEX risk_blocks_active_network_idx ON anti_fraud.risk_blocks USING gist (network inet_ops)
    WHERE network IS NOT NULL AND lifted_at IS NULL;

-- Assessments record which operator blocks applied, and what shadow rules found:
--   shadow_signals   findings of rules that did not affect the decision (CODE:OUTCOME)
--   shadow_decision  the decision had every shadow rule been enforced; NULL when no shadow rules ran
ALTER TABLE anti_fraud.authentication_assessments
    ADD COLUMN applied_blocks uuid[] NOT NULL DEFAULT '{}',
    ADD COLUMN shadow_signals varchar(64)[] NOT NULL DEFAULT '{}',
    ADD COLUMN shadow_decision varchar(16) CHECK (shadow_decision IN ('ALLOW', 'DENY', 'STEP_UP'));
ALTER TABLE anti_fraud.authentication_assessments
    ALTER COLUMN applied_blocks DROP DEFAULT,
    ALTER COLUMN shadow_signals DROP DEFAULT,
    ADD CONSTRAINT assessments_shadow_complete CHECK (shadow_decision IS NOT NULL OR cardinality(shadow_signals) = 0);
