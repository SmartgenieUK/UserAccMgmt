-- One-off clean-up for the switch from the Stripe sandbox to the live Stripe account.
-- Run once, in the same window as STRIPE_API_KEY / STRIPE_WEBHOOK_SECRET / STRIPE_PRICE_MAP go live:
--   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f scripts/live-stripe-switch.sql
--
-- Why: every Stripe id UAM holds today belongs to the sandbox, which the live account does not know.
--   * an org's sandbox customer id makes checkout ask live Stripe about it and fail (stripe_unavailable);
--   * a sandbox subscription row still marked live refuses checkout (subscription_exists) and no sandbox
--     webhook will ever close it.
-- What: back up the affected rows, then clear organisations' customer ids and close every Stripe-sourced
-- subscription. Manual grants (source='manual') are untouched. Undo: restore from the two backup tables.

BEGIN;

CREATE TABLE stripe_sandbox_backup_organizations AS
    SELECT id, stripe_customer_id FROM organizations WHERE stripe_customer_id IS NOT NULL;

CREATE TABLE stripe_sandbox_backup_subscriptions AS
    SELECT * FROM subscriptions WHERE source = 'stripe';

UPDATE organizations SET stripe_customer_id = NULL WHERE stripe_customer_id IS NOT NULL;

UPDATE subscriptions
   SET status = 'cancelled', cancel_at_period_end = false,
       stripe_customer_id = NULL, stripe_subscription_id = NULL, updated_at = now()
 WHERE source = 'stripe';

SELECT (SELECT count(*) FROM stripe_sandbox_backup_organizations) AS organisations_cleared,
       (SELECT count(*) FROM stripe_sandbox_backup_subscriptions) AS subscriptions_closed;

COMMIT;

-- Undo (only if the switch is rolled back to the sandbox):
-- BEGIN;
-- UPDATE organizations o SET stripe_customer_id = b.stripe_customer_id
--   FROM stripe_sandbox_backup_organizations b WHERE o.id = b.id;
-- UPDATE subscriptions s SET status = b.status, cancel_at_period_end = b.cancel_at_period_end,
--        stripe_customer_id = b.stripe_customer_id, stripe_subscription_id = b.stripe_subscription_id
--   FROM stripe_sandbox_backup_subscriptions b WHERE s.id = b.id;
-- COMMIT;
