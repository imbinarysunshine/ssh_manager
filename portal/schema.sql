CREATE TABLE IF NOT EXISTS directory_users (
    id integer PRIMARY KEY, name text NOT NULL, email text NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS public_keys (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id integer NOT NULL REFERENCES directory_users,
    public_key text NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS servers (
    id text PRIMARY KEY, project text NOT NULL, name text NOT NULL,
    desired_revision integer NOT NULL DEFAULT 1,
    applied_revision integer NOT NULL DEFAULT 0,
    retry_at timestamptz NOT NULL DEFAULT now(), last_error text
);
CREATE TABLE IF NOT EXISTS grants (
    user_id integer REFERENCES directory_users,
    server_id text REFERENCES servers,
    PRIMARY KEY (user_id, server_id)
);
CREATE TABLE IF NOT EXISTS proposals (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id integer NOT NULL REFERENCES directory_users,
    server_id text NOT NULL REFERENCES servers,
    operation text NOT NULL CHECK (operation IN ('add', 'remove')),
    reason text NOT NULL,
    requester text NOT NULL,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
    reviewer text, created_at timestamptz NOT NULL DEFAULT now(),
    decided_at timestamptz, revision integer
);
CREATE UNIQUE INDEX IF NOT EXISTS one_pending_proposal
    ON proposals (user_id, server_id) WHERE status = 'pending';
ALTER TABLE proposals ADD COLUMN IF NOT EXISTS deployment_status text
    CHECK (deployment_status IN ('verified', 'superseded'));
ALTER TABLE proposals ADD COLUMN IF NOT EXISTS requester_actor text;
ALTER TABLE proposals ADD COLUMN IF NOT EXISTS deployment_at timestamptz;
CREATE TABLE IF NOT EXISTS jira_requests (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'uncertain', 'failed', 'sent')),
    retry_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    issue_key text,
    result text
);
ALTER TABLE proposals ADD COLUMN IF NOT EXISTS jira_request_id bigint REFERENCES jira_requests;
CREATE INDEX IF NOT EXISTS proposals_jira_request ON proposals (jira_request_id) WHERE jira_request_id IS NOT NULL;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS verified_at timestamptz;
ALTER TABLE directory_users ADD COLUMN IF NOT EXISTS disabled_at timestamptz;

CREATE TABLE IF NOT EXISTS okta_disables (
    user_id integer PRIMARY KEY REFERENCES directory_users,
    disabled_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    processed_at timestamptz
);

CREATE TABLE IF NOT EXISTS revocation_targets (
    user_id integer REFERENCES okta_disables,
    server_id text REFERENCES servers,
    revision integer NOT NULL,
    verified_at timestamptz,
    PRIMARY KEY (user_id, server_id)
);

CREATE TABLE IF NOT EXISTS okta_identity_links (
    issuer text NOT NULL,
    subject text NOT NULL,
    user_id integer NOT NULL UNIQUE REFERENCES directory_users,
    PRIMARY KEY (issuer, subject)
);

CREATE TABLE IF NOT EXISTS okta_lifecycle_events (
    issuer text NOT NULL,
    event_id text NOT NULL,
    event_type text NOT NULL,
    subject text NOT NULL,
    published_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    user_id integer REFERENCES directory_users,
    source text NOT NULL CHECK (source IN ('system_log', 'fixture')),
    PRIMARY KEY (issuer, event_id)
);

ALTER TABLE okta_disables ADD COLUMN IF NOT EXISTS event_issuer text;
ALTER TABLE okta_disables ADD COLUMN IF NOT EXISTS event_id text;
ALTER TABLE okta_disables ADD COLUMN IF NOT EXISTS requested_by text;
ALTER TABLE okta_identity_links ADD COLUMN IF NOT EXISTS linked_at timestamptz;
ALTER TABLE okta_identity_links ALTER COLUMN linked_at SET DEFAULT clock_timestamp();

CREATE TABLE IF NOT EXISTS okta_log_cursors (
    issuer text PRIMARY KEY,
    next_url text NOT NULL
);
ALTER TABLE okta_log_cursors ADD COLUMN IF NOT EXISTS last_success_at timestamptz;

ALTER TABLE servers ADD COLUMN IF NOT EXISTS key_scan_requested boolean NOT NULL DEFAULT true;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS key_scan_attempted_at timestamptz;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS key_scan_checked_at timestamptz;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS key_scan_failed boolean NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS installed_server_keys (
    server_id text REFERENCES servers,
    account text NOT NULL CHECK (account IN ('project_east', 'project_west')),
    fingerprint text NOT NULL,
    PRIMARY KEY (server_id, account, fingerprint)
);

CREATE TABLE IF NOT EXISTS server_key_observations (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    server_id text NOT NULL REFERENCES servers,
    user_id integer REFERENCES directory_users,
    account text NOT NULL,
    fingerprint text NOT NULL,
    installed boolean NOT NULL
);

CREATE OR REPLACE VIEW access_audit AS
    SELECT stage.occurred_at, 'request:' || p.id || ':' || stage.event_order AS sort_id,
           stage.action, p.server_id, p.user_id, p.requester,
           CASE WHEN p.reviewer <> 'Okta: user disabled' THEN p.reviewer END AS approver,
           stage.actor, initcap(p.operation) || ' access · ' || p.reason AS detail,
           'Request #' || p.id AS reference
      FROM proposals p CROSS JOIN LATERAL (VALUES
          (1, p.created_at, 'Request submitted', p.requester, true),
          (2, p.decided_at, CASE WHEN p.status = 'approved' THEN 'Request approved' ELSE 'Request rejected' END,
              p.reviewer, p.status IN ('approved', 'rejected')),
          (3, p.deployment_at, CASE WHEN p.deployment_status = 'verified' THEN 'Server change verified' ELSE 'Request superseded' END,
              'Reconciliation worker', p.deployment_status IS NOT NULL)
      ) AS stage(event_order, occurred_at, action, actor, visible) WHERE stage.visible
    UNION ALL
    SELECT e.received_at, 'okta:' || e.issuer || ':' || e.event_id, 'Okta event received', NULL, e.user_id,
           NULL, NULL, CASE WHEN e.source = 'fixture' THEN 'Okta test fixture' ELSE 'Okta System Log' END,
           e.event_type || CASE WHEN e.user_id IS NULL THEN ' · No linked portal user' ELSE '' END,
           e.event_id FROM okta_lifecycle_events e
    UNION ALL
    SELECT d.disabled_at, 'disable:' || d.user_id, 'Disable queued', NULL, d.user_id, d.requested_by,
           NULL, coalesce(d.requested_by, CASE WHEN d.event_id IS NULL THEN 'Portal simulator' ELSE 'Okta lifecycle' END),
           'Offboarding queued across managed servers', d.event_id FROM okta_disables d
    UNION ALL
    SELECT d.processed_at, 'processed:' || d.user_id, 'Access revoked in portal', NULL, d.user_id, d.requested_by,
           NULL, 'Reconciliation worker', 'Grants cleared and pending requests rejected', d.event_id
      FROM okta_disables d WHERE d.processed_at IS NOT NULL
    UNION ALL
    SELECT r.verified_at, 'revoked:' || r.user_id || ':' || r.server_id, 'Removal verified on server', r.server_id,
           r.user_id, d.requested_by, NULL, 'Reconciliation worker', 'Managed key files verified', d.event_id
      FROM revocation_targets r JOIN okta_disables d USING (user_id) WHERE r.verified_at IS NOT NULL
    UNION ALL
    SELECT l.linked_at, 'identity:' || l.user_id, 'Okta identity linked', NULL, l.user_id,
           NULL, NULL, 'Directory administration', 'Portal user mapped to Okta', NULL
      FROM okta_identity_links l
    UNION ALL
    SELECT o.observed_at, 'key:' || o.id, CASE WHEN o.installed THEN 'Key observed on server' ELSE 'Key no longer observed' END,
           o.server_id, o.user_id, NULL, NULL, 'Server inventory', o.account || ' · ' || o.fingerprint, NULL
      FROM server_key_observations o;
