-- INTERVAL '90 days' counts calendar days in the session time zone, so it is an hour short when the spring
-- clock change falls inside the block: a 90-day block was refused and a confirmed fraud review failed.
-- The service limits a block to exactly 90 * 24 hours, and so does this constraint in every time zone.
ALTER TABLE anti_fraud.risk_blocks
    DROP CONSTRAINT risk_blocks_bounded_life,
    ADD CONSTRAINT risk_blocks_bounded_life CHECK (expires_at > placed_at AND expires_at <= placed_at + INTERVAL '2160 hours');
