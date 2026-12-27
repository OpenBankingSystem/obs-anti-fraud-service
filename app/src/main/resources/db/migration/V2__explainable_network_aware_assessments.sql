-- Assessments become self-describing domain records instead of stored wire responses:
--   client_network            the velocity subject: the IPv4 address, or the IPv6 /64 a subscriber can rotate inside
--   required_assurance_policy step-up policy, previously only inside the serialized response
--   signals                   every rule finding (CODE:OUTCOME), so each decision can be explained in audit
--   policy_revision           fingerprint of the policy configuration that made the decision
ALTER TABLE anti_fraud.authentication_assessments
    ADD COLUMN client_network cidr,
    ADD COLUMN required_assurance_policy varchar(128),
    ADD COLUMN signals varchar(64)[] NOT NULL DEFAULT '{}',
    ADD COLUMN policy_revision varchar(64);

-- V1 accepted only customer-login-mfa-v1 at startup, so every stored STEP_UP response carried exactly that policy.
-- V1 recorded no rule findings: those rows keep an empty signal list and an explicit legacy revision.
UPDATE anti_fraud.authentication_assessments
   SET client_network = network(set_masklen(client_ip, CASE family(client_ip) WHEN 4 THEN 32 ELSE 64 END)),
       required_assurance_policy = CASE decision WHEN 'STEP_UP' THEN 'customer-login-mfa-v1' END,
       policy_revision = 'legacy-v1';

-- Every response field is now a column, so the serialized copy is redundant.
ALTER TABLE anti_fraud.authentication_assessments
    ALTER COLUMN client_network SET NOT NULL,
    ALTER COLUMN policy_revision SET NOT NULL,
    ALTER COLUMN signals DROP DEFAULT,
    DROP COLUMN response,
    ADD CONSTRAINT assessments_network_contains_ip CHECK (client_ip <<= client_network),
    ADD CONSTRAINT assessments_step_up_assurance CHECK ((decision = 'STEP_UP') = (required_assurance_policy IS NOT NULL));

DROP INDEX anti_fraud.assessments_ip_window_idx;
CREATE INDEX assessments_network_window_idx ON anti_fraud.authentication_assessments (client_network, received_at DESC);
