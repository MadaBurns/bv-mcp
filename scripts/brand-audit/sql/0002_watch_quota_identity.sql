-- Who a brand audit watch counts against, for the active-watch limit and the
-- monthly brand audit budget.
-- Apply exactly once to BRAND_AUDIT_DB before deploying the code that reads
-- these columns. Production D1 writes remain operator-gated.
--
-- All three columns stay NULL on existing rows: such a watch counts under its
-- owner_id and its scheduled runs are not charged.

-- The organisation for a caller who signs in through one, else the owner_id.
ALTER TABLE brand_audit_watches ADD COLUMN quota_principal_id TEXT;
-- The caller's tier at registration. NULL = scheduled runs are not charged.
ALTER TABLE brand_audit_watches ADD COLUMN quota_tier TEXT;
-- Epoch ms until which a watch with a spent monthly budget is left alone.
ALTER TABLE brand_audit_watches ADD COLUMN quota_resume_at INTEGER;
