# Manual rollback SQL

`migrations.Apply` (`migrations.go`) is forward-only: it applies every
`NNNNNN_*.sql` file in this directory once, tracked in a `schema_migrations`
ledger, and there is no `migrate down` command. That is an intentional MVP
simplification, not an oversight — but issue #17 asks for rollback
*documentation* to exist and to actually be checked, so this file is the
maintained, hand-verified reverse of every migration in this directory, and
`tests/e2e/suites/30-migrations-rollback.sh` mechanically executes it against
a real scratch database (apply all forward, apply this file's SQL in reverse
migration order, confirm the schema returns to empty, re-apply forward,
confirm the ledger matches again) so this document cannot silently drift from
the schema it describes.

**Rules for keeping this file honest:**
- Every migration added to this directory gets a section here in the same
  commit, in the same numeric position (rollback runs in *reverse* numeric
  order — highest-numbered migration rolled back first, since later
  migrations may depend on earlier ones' tables/columns).
- A rollback statement that can fail on non-empty/incompatible data (e.g.
  restoring a stricter CHECK constraint) says so explicitly, with the
  precondition that makes it safe.
- Where forward data was *transformed* (not just added), rollback cannot
  losslessly undo it; that is called out rather than papered over with SQL
  that merely doesn't error.

Run manually (against a real database, never against `$POSTGRES_DB` in the
Compose dev stack unless you mean it) with `psql -f`, applying each block in
descending migration number: 000048 first, 000001 last. The sections are not
in that order in this file (some later migrations come first), so take each
block by its heading number, not by its position.

## 000033_drop_escrow_settlements.sql
```sql
CREATE TABLE IF NOT EXISTS escrow_settlements (
    settlement_id uuid PRIMARY KEY,
    lease_id bigint NOT NULL CHECK (lease_id > 0),
    sequence bigint NOT NULL CHECK (sequence > 0),
    evidence_id uuid NOT NULL REFERENCES metering_evidence (evidence_id),
    kind text NOT NULL CHECK (kind IN ('stream', 'terminal')),
    period_start timestamptz NOT NULL,
    period_end timestamptz NOT NULL,
    charge_total bigint NOT NULL CHECK (charge_total >= 0),
    onchain_start bigint,
    onchain_end bigint,
    status text NOT NULL DEFAULT 'queued' CHECK (status IN
        ('queued', 'submitting', 'finalized', 'superseded', 'failed_terminal')),
    tx_hash bytea,
    block_number bigint,
    block_hash bytea,
    attempts integer NOT NULL DEFAULT 0,
    last_error text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (lease_id, sequence)
);

CREATE INDEX IF NOT EXISTS escrow_settlements_pending_idx
    ON escrow_settlements (status, created_at) WHERE status IN ('queued', 'submitting');
```
The table comes back empty. Nothing is lost: the migration drops it only when
every row is an unsubmitted copy of its `metering_evidence` and `invoice_lines`
rows.

If it finds any other row, it fails and drops nothing, and the Control Plane
does not start on this version. No released program submitted settlements, so
such a row was written by hand or by a test. List them with the query in the
migration, export the table if the rows matter
(`pg_dump -t escrow_settlements`), delete those rows and start again.

## 000034_metering_dispute_limits.sql
```sql
DROP TRIGGER IF EXISTS metering_disputes_limits ON metering_disputes;
DROP FUNCTION IF EXISTS metering_disputes_enforce_limits();
DROP INDEX IF EXISTS metering_disputes_one_open_per_party_idx;
ALTER TABLE metering_disputes DROP COLUMN IF EXISTS resolved_by;
```
Rolling back removes the limits and the resolver column only. Every dispute row
stays. After the rollback a tenant can again hold more than five open disputes
of one party, and a line can again hold more than one open dispute of one party.
The resolver of resolved disputes is lost; the outcome and resolved_at stay.

## 000032_metering_final_statement.sql
```sql
DROP INDEX IF EXISTS metering_evidence_lease_totals_idx;
ALTER TABLE metering_evidence
    DROP COLUMN IF EXISTS final_statement,
    DROP COLUMN IF EXISTS total_cpu_core_seconds,
    DROP COLUMN IF EXISTS total_ram_mb_seconds,
    DROP COLUMN IF EXISTS total_storage_gb_seconds,
    DROP COLUMN IF EXISTS total_network_egress_mb,
    DROP COLUMN IF EXISTS total_network_ingress_mb,
    DROP COLUMN IF EXISTS total_gpu_seconds;
```
Rolling back loses the signed totals and which evidence rows were signed as
final. Signatures cover both, so those rows can no longer be re-verified or
settled.

## 000029_workload_lease_release.sql
```sql
DROP INDEX IF EXISTS workloads_failed_onchain_lease_idx;
ALTER TABLE workloads DROP COLUMN IF EXISTS lease_released_at;
```

## 000037_busy_wait.sql
```sql
ALTER TABLE workloads DROP COLUMN IF EXISTS busy_since;
```

## 000038_keep_data_stop.sql
```sql
DROP INDEX IF EXISTS workloads_keep_data_stop_idx;
ALTER TABLE workloads DROP COLUMN IF EXISTS keep_data_stop_due_at;
```
A stop that no Agent has answered yet is forgotten: that container runs until its
tenant's stop or its lease's end.

## 000035_lease_release_checked.sql
```sql
ALTER TABLE workloads DROP COLUMN IF EXISTS lease_checked_at;
```

## 000028_event_log_composite_signature.sql
```sql
ALTER TABLE event_log DROP COLUMN IF EXISTS composite_signature;
```
Rollback here discards the ML-DSA-bearing audit copy of each entry's
signature. `event_id`, the hash chain and the Ed25519 `signature` are
untouched, so every entry still verifies as a legacy entry and witnesses
keep working; only the post-quantum evidence is lost.

## 000027_metering_composite_signature.sql
```sql
ALTER TABLE metering_evidence DROP COLUMN IF EXISTS composite_signature;
```
Rollback here discards the stored ML-DSA-bearing audit copy of each
evidence row's signature. The Ed25519 `signature`, the evidence hash and
every invoice line are untouched, so billing and on-chain settlement are
unaffected; only the post-quantum audit trail is lost.

## 000026_provider_composite_key.sql
```sql
ALTER TABLE provider_join_challenges DROP COLUMN IF EXISTS composite_public_key;
ALTER TABLE providers DROP COLUMN IF EXISTS composite_public_key;
```
Rollback here loses the registered ML-DSA half of every upgraded provider
identity; the Ed25519 identity, the provider id and the on-chain account
are untouched, so providers keep working and re-register their composite
key at their next join (dual-accept, ADR-050 stage 1).

## 000025_escrow_settlements.sql
```sql
DROP INDEX IF EXISTS escrow_settlements_pending_idx;
DROP TABLE IF EXISTS escrow_settlements;
```
Rollback here is lossy in the same way every outbox/ledger migration in
this directory is: `escrow_settlements` is the durable record of which
accepted evidence was settled on-chain (and which is still pending), so
dropping it destroys that settlement history, not merely a cache of it.
Nothing else references the table, which 000033 drops, and
`metering_evidence`/`invoice_lines` are untouched -- rolling this back
never breaks off-chain billing; it only means pending settlements are
forgotten and already-finalized ones lose their off-chain tracking rows
(the on-chain `EscrowStreamed`/`EscrowSettled` events remain the
chain-side record).

## 000024_event_log.sql
```sql
ALTER TABLE workloads DROP COLUMN IF EXISTS lease_block_hash;
DROP TABLE IF EXISTS event_log_witness_acks;
DROP INDEX IF EXISTS event_log_rejections_subject_idx;
DROP TABLE IF EXISTS event_log_rejections;
DROP INDEX IF EXISTS event_log_subject_type_recorded_idx;
DROP INDEX IF EXISTS event_log_subject_idx;
DROP TABLE IF EXISTS event_log;
```
Rollback here is lossy in the same way every append-only-log migration in
this directory is: `event_log`/`event_log_rejections`/
`event_log_witness_acks` are the *authoritative* signed history for every
workload-lifecycle transition once ADR-039's dual-write is active (ADR-039
§11) -- dropping them destroys that history, not merely a cache of it.
`workloads` itself stays the live, directly-written table it already is,
per ADR-039 §11 -- this migration adds a new table and one new nullable
column (`lease_block_hash`), and never changes what any other statement
writes. The one honest caveat to "completely unaffected": `MarkLeased`
writes that new column in BOTH the dual-write path and the toggle-off
fallback (it carries the lease's chain-anchor block forward for every
later event, and keeping it populated while the toggle is off is harmless
-- the column is nullable and nothing else reads it when no events are
being appended), so the fallback path is not byte-for-byte the pre-ADR-039
SQL; every other statement is. Rolling this back never breaks
workload-lifecycle correctness; it only
means no witness can independently verify or replay what happened
afterward. The governed toggle (ADR-039 §11, `Worker.SetEventLog`) is the
operationally-correct way to stop *writing* new event_log rows without
losing the history already recorded; this DROP is for a genuine schema
rollback, not the normal way to disable the feature.

## 000023_neutron_networks_subnets_security_groups.sql
```sql
DROP INDEX IF EXISTS neutron_port_security_groups_group_idx;
DROP INDEX IF EXISTS neutron_port_security_groups_port_idx;
DROP TABLE IF EXISTS neutron_port_security_groups;
DROP INDEX IF EXISTS neutron_security_group_rules_dedup_idx;
DROP INDEX IF EXISTS neutron_security_group_rules_group_idx;
DROP TABLE IF EXISTS neutron_security_group_rules;
DROP INDEX IF EXISTS neutron_security_groups_project_idx;
DROP TABLE IF EXISTS neutron_security_groups;
DROP INDEX IF EXISTS neutron_ports_workload_idx;
DROP INDEX IF EXISTS neutron_ports_network_idx;
DROP INDEX IF EXISTS neutron_ports_project_idx;
DROP INDEX IF EXISTS neutron_ports_subnet_fixed_ip_idx;
DROP TABLE IF EXISTS neutron_ports;
DROP INDEX IF EXISTS neutron_subnets_project_idx;
DROP INDEX IF EXISTS neutron_subnets_network_idx;
DROP INDEX IF EXISTS neutron_subnets_cidr_idx;
DROP TABLE IF EXISTS neutron_subnets;
DROP INDEX IF EXISTS neutron_networks_project_idx;
DROP TABLE IF EXISTS neutron_networks;
```

## 000022_frontend_releases.sql
```sql
DROP INDEX IF EXISTS frontend_releases_active_idx;
DROP TABLE IF EXISTS frontend_releases;
```

## 000021_cinder_volumes.sql
```sql
DROP INDEX IF EXISTS cinder_volumes_attached_workload_idx;
DROP INDEX IF EXISTS cinder_volumes_provider_state_idx;
DROP INDEX IF EXISTS cinder_volumes_project_idx;
DROP TABLE IF EXISTS cinder_volumes;
```

## 000020_nova_server_metadata.sql
```sql
DROP TABLE IF EXISTS nova_server_metadata;
```

## 000019_workload_vm_image_digest.sql
```sql
ALTER TABLE workloads DROP COLUMN IF EXISTS vm_image_sha256;
```

## 000018_glance_images.sql
```sql
DROP INDEX IF EXISTS glance_images_public_idx;
DROP INDEX IF EXISTS glance_images_project_idx;
DROP TABLE IF EXISTS glance_images;
```

## 000017_projects_and_quotas.sql
Precondition: no `api_keys` or `workloads` row currently has `project_id` set
to a project this rollback is about to delete transitively via `DROP TABLE
projects` failing on the FK -- in practice this means rolling back 000017
only makes sense against an empty/fresh scratch database (suite 30's case),
the same caveat 000009's section below already states for `users`/
`workloads.owner_id`.
```sql
DROP INDEX IF EXISTS api_keys_project_idx;
ALTER TABLE api_keys DROP COLUMN IF EXISTS project_id;
DROP INDEX IF EXISTS workloads_project_idx;
ALTER TABLE workloads DROP COLUMN IF EXISTS project_id;
DROP TABLE IF EXISTS project_quotas;
DROP TABLE IF EXISTS project_memberships;
DROP INDEX IF EXISTS projects_name_idx;
DROP TABLE IF EXISTS projects;
```

## 000016_metering_evidence_and_invoices.sql
Drop order matters here (no `CASCADE`): `metering_disputes` references
`invoice_lines`, which references `metering_evidence`; the other two new
tables (`metering_evidence_rejections`, `metering_cursors`) have no FK to
any other table this migration added.
```sql
DROP TABLE IF EXISTS metering_disputes;
DROP TABLE IF EXISTS invoice_lines;
DROP TABLE IF EXISTS metering_evidence_rejections;
DROP TABLE IF EXISTS metering_evidence;
DROP TABLE IF EXISTS metering_cursors;
```

## 000015_workload_bandwidth_usage.sql
```sql
DROP TABLE IF EXISTS workload_bandwidth_usage;
```

## 000014_audit_events.sql
```sql
DROP TABLE IF EXISTS audit_events;
```

## 000013_operator_role_levels.sql
Not losslessly reversible: the forward migration's
`UPDATE users SET role = 'operator_admin' WHERE role = 'operator'` collapses
information (every legacy `'operator'` row becomes indistinguishable from a
row that was granted `'operator_admin'` directly after this migration ran).
The SQL below restores the *shape* (the two-level constraint reverts to the
one-level one) and coerces every `operator_admin`/`operator_readonly` row
back to `'operator'`, which is safe to run but is a real, irreversible loss
of the read-only/admin distinction if any had been granted. Do not roll this
back once ADR-016's two operator levels are in real use; the two-line UPDATE
below is the only lossy step in this entire document.
```sql
UPDATE users SET role = 'operator' WHERE role IN ('operator_admin', 'operator_readonly');
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check;
ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN ('tenant', 'operator'));
```

## 000012_user_roles.sql
```sql
ALTER TABLE users DROP COLUMN IF EXISTS role;
```

## 000011_wallet_login.sql
```sql
DROP TABLE IF EXISTS wallet_accounts;
DROP TABLE IF EXISTS user_login_challenges;
```

## 000010_workload_bandwidth_reservation.sql
Precondition: no other session holds the covering index while this runs
(same caveat as any `DROP INDEX` on a live table; Compose's control-plane
should be stopped or this run against a scratch database, which is what
suite 30 does).
```sql
DROP INDEX IF EXISTS workloads_provider_reservation_idx;
CREATE INDEX IF NOT EXISTS workloads_provider_reservation_idx
    ON workloads (provider_id)
    INCLUDE (reserved_cpu_millicores, reserved_ram_mb, reserved_storage_gb)
    WHERE state IN ('LEASE_PENDING', 'LEASED', 'DEPLOYING', 'RUNNING');
ALTER TABLE workloads DROP COLUMN IF EXISTS reserved_egress_mbps;
ALTER TABLE workloads DROP COLUMN IF EXISTS reserved_ingress_mbps;
```

## 000009_users_and_api_keys.sql
Precondition: no `workloads` row currently has `owner_id` set to a user this
rollback is about to delete transitively via `DROP TABLE users` failing on
the FK -- in practice this means rolling back 000009 only makes sense with
an empty `workloads` table (a fresh scratch database, as suite 30 uses), not
against a database with real tenant history.
```sql
ALTER TABLE workloads DROP COLUMN IF EXISTS owner_id;
DROP TABLE IF EXISTS api_keys;
DROP TABLE IF EXISTS users;
```

## 000008_workload_capacity_reservation.sql
```sql
DROP INDEX IF EXISTS workloads_provider_reservation_idx;
ALTER TABLE workloads DROP COLUMN IF EXISTS reserved_storage_gb;
ALTER TABLE workloads DROP COLUMN IF EXISTS reserved_ram_mb;
ALTER TABLE workloads DROP COLUMN IF EXISTS reserved_cpu_millicores;
```

## 000007_workload_worker_claims.sql
```sql
DROP INDEX IF EXISTS workloads_worker_claim_idx;
ALTER TABLE workloads DROP COLUMN IF EXISTS worker_id;
```

## 000006_workload_stop.sql
Precondition: no `workloads` row is currently in `'STOPPING'` or
`'STOPPED'` -- restoring the narrower CHECK constraint fails otherwise (by
design: the constraint is what makes an incompatible rollback fail loudly
instead of leaving inconsistent data behind).
```sql
ALTER TABLE workloads DROP COLUMN IF EXISTS stop_requested_at;
ALTER TABLE workloads DROP COLUMN IF EXISTS stop_request_id;
ALTER TABLE workloads DROP CONSTRAINT IF EXISTS workloads_state_check;
ALTER TABLE workloads ADD CONSTRAINT workloads_state_check CHECK (state IN (
    'REQUESTED', 'SCHEDULING', 'LEASE_PENDING', 'LEASED',
    'DEPLOYING', 'RUNNING', 'COMPLETED', 'FAILED'
));
```

## 000005_workload_lease_sequence.sql
```sql
DROP SEQUENCE IF EXISTS workload_lease_id_seq;
```

## 000004_workloads.sql
Depends on every migration above this one already being rolled back first
(000005's sequence and every `ALTER TABLE workloads ADD COLUMN` from
000006-000010 must already be gone, or this DROP TABLE simply takes them
with it -- which is also fine, `DROP TABLE` is not column-order-sensitive,
but the columns/indexes those migrations documented rolling back will
already have been removed by this point if this file is applied top to
bottom as intended).
```sql
DROP TABLE IF EXISTS workloads;
```

## 000003_provider_agent_endpoint.sql
```sql
ALTER TABLE providers DROP COLUMN IF EXISTS agent_endpoint;
ALTER TABLE provider_join_challenges DROP COLUMN IF EXISTS agent_endpoint;
```

## 000002_provider_chain_registration.sql
```sql
DROP TABLE IF EXISTS provider_chain_registrations;
ALTER TABLE providers DROP COLUMN IF EXISTS activated_at;
ALTER TABLE providers DROP COLUMN IF EXISTS updated_at;
```

## 000001_provider_join.sql
```sql
DROP TABLE IF EXISTS provider_join_completions;
DROP TABLE IF EXISTS provider_join_challenges;
DROP TABLE IF EXISTS providers;
```

## 000030_provider_attested_subject.sql
```sql
DELETE FROM event_log WHERE subject_type = 'PROVIDER_ATTESTED';
ALTER TABLE event_log DROP CONSTRAINT IF EXISTS event_log_subject_type_check;
ALTER TABLE event_log ADD CONSTRAINT event_log_subject_type_check
    CHECK (subject_type IN ('WORKLOAD_LIFECYCLE', 'LEASE_CORRELATION', 'METERING_EVIDENCE'));
```

## schema_migrations
Not a numbered migration -- `migrations.Apply` creates this ledger table
itself, outside the embedded `.sql` files. A full rollback (all of the above,
in order) leaves it present but empty; drop it last only if you want no
trace at all that migrations ever ran here:
```sql
DROP TABLE IF EXISTS schema_migrations;
```

## 000031_api_key_subject_scope.sql
```sql
ALTER TABLE api_keys DROP COLUMN IF EXISTS subject_scope;
```

## 000036_stop_deferred_lease.sql

```sql
ALTER TABLE workloads DROP COLUMN IF EXISTS lease_close_deferred;
```

## 000039_pulling_marker_index.sql
```sql
DROP INDEX IF EXISTS workloads_pulling_owner_provider;
```

## 000040_busy_wait_order.sql

```sql
DROP INDEX IF EXISTS workloads_busy_provider;
ALTER TABLE workloads DROP COLUMN IF EXISTS pull_given_up;
```

## 000041_first_refusal.sql

```sql
ALTER TABLE workloads DROP COLUMN IF EXISTS first_refusal_at;
```

## 000042_provider_present_key.sql

```sql
BEGIN;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM providers
               WHERE key_rotations <> 0 OR COALESCE(present_public_key, public_key) IS DISTINCT FROM public_key) THEN
        RAISE EXCEPTION 'migration 000042 rollback refused: a provider has a key in force other than its account';
    END IF;
END
$$;
ALTER TABLE providers DROP CONSTRAINT IF EXISTS providers_composite_pending_check;
ALTER TABLE providers DROP CONSTRAINT IF EXISTS providers_composite_key_in_force_check;
DROP INDEX IF EXISTS providers_key_in_force_unique;
ALTER TABLE providers
    ADD CONSTRAINT providers_composite_public_key_check CHECK (composite_public_key IS NULL OR (
        octet_length(composite_public_key) = 1984
        AND substring(composite_public_key from 1 for 32) = public_key
    ));
ALTER TABLE providers DROP COLUMN IF EXISTS composite_key_pending;
ALTER TABLE providers DROP COLUMN IF EXISTS key_in_force_block;
ALTER TABLE providers DROP COLUMN IF EXISTS key_rotations;
ALTER TABLE providers DROP COLUMN IF EXISTS present_public_key;
COMMIT;
```
This script is one transaction, and it refuses before it drops anything if any
provider has rotated: then its key in force, its composite key and its counter
are kept, and the rollback changes nothing. Run it with `psql -f` with or without
`ON_ERROR_STOP`: after the refusal every later statement fails inside the aborted
transaction, and `COMMIT` then rolls the whole script back. Roll back only while
no provider's key in force differs from its account and no counter is above zero.
A rotated provider cannot get its account's composite key back without re-joining.

## 000043_key_in_force_state.sql

```sql
ALTER TABLE providers DROP COLUMN IF EXISTS key_in_force_unknown;
ALTER TABLE providers DROP COLUMN IF EXISTS key_checked_at;
ALTER TABLE providers DROP COLUMN IF EXISTS key_unknown_rotations;
ALTER TABLE providers DROP COLUMN IF EXISTS key_unknown_block;
```
Rolling this back loses the read times and the unknown marks. A provider whose key in force is
unknown would then be accepted again under the key it had. Roll back only while no provider is marked unknown.

## 000044_join_v2_challenges.sql

Roll back only with no join challenge open. Challenges are short-lived, so this is safe once they have expired. A challenge begun
with these columns would lose its account, counter and join version.

```sql
BEGIN;
ALTER TABLE provider_join_challenges
    DROP COLUMN IF EXISTS chain_reads,
    DROP COLUMN IF EXISTS join_version,
    DROP COLUMN IF EXISTS rotations,
    DROP COLUMN IF EXISTS account;
COMMIT;
```

```sql
BEGIN;
ALTER TABLE provider_join_challenges DROP COLUMN IF EXISTS join_version;
ALTER TABLE provider_join_challenges DROP COLUMN IF EXISTS rotations;
ALTER TABLE provider_join_challenges DROP COLUMN IF EXISTS account;
ALTER TABLE provider_join_challenges DROP COLUMN IF EXISTS chain_reads;
COMMIT;
```

## 000045_provider_certificates.sql

Rolling back removes every record. Afterwards a certificate that names a provider is no longer checked against one, so roll back only as a whole step, never to keep such a check off.

```sql
BEGIN;
DROP INDEX IF EXISTS provider_certificates_provider_idx;
DROP TABLE IF EXISTS provider_certificates;
COMMIT;
```

## 000046_provider_certificate_expiry.sql

Rolling back drops the expiry of every record. The Control Plane then cannot prune a record whose certificate has run out, so roll back only with 000045's own rollback, never to keep the table.

```sql
BEGIN;
DROP INDEX IF EXISTS provider_certificates_expiry_idx;
ALTER TABLE provider_certificates DROP COLUMN IF EXISTS expires_at;
COMMIT;
```

## 000047_metering_epoch.sql

Rolling back forgets the accepted metering epoch. Invoices already issued stay as they are. A Control Plane that still
has `OPENINFRA_METERING_EPOCH` set would then refuse a date that has passed, so remove the setting in the same step.

The same refusal follows the restore of a backup taken before the date was accepted. To keep that date, put the row back
with `INSERT INTO metering_epoch (starts_at) VALUES ('<the accepted date>');` before starting the Control Plane.

```sql
BEGIN;
DROP TABLE IF EXISTS metering_epoch;
COMMIT;
```

## 000048_final_statement_windows.sql

Rolling back forgets how long the Control Plane has asked for each final statement. Roll the Control Plane back to a
version from before this table in the same step: the later one cannot collect usage without it.

```sql
BEGIN;
DROP TABLE IF EXISTS final_statement_windows;
COMMIT;
```

## 000049_cinder_create_keys.sql

Rolling back forgets which volume each Idempotency-Key made: a client that repeats a create after it makes a second
volume. The volumes themselves stay. Roll the Control Plane back in the same step: the later one cannot create a volume
with a key without this table.

```sql
BEGIN;
DROP TABLE IF EXISTS cinder_create_keys;
COMMIT;
```

## 000050_openstack_create_keys.sql

Rolling back forgets the idempotency keys of the other OpenStack-style creates (networks, subnets, ports, security
groups, rules and images). Resources already made stay as they are. A client that repeats a keyed create after the
rollback gets a new resource, so a rollback during a retry storm can create a second one. Roll the Control Plane back
to a version from before this table in the same step: the later one reads the table on every keyed create.

```sql
BEGIN;
DROP TABLE IF EXISTS openstack_create_keys;
COMMIT;
```

## 000051_network_object_cap.sql

Rolling back removes the per-project cap on networking objects. Objects already created stay as they are, and the
creates no longer refuse at a cap. Roll the Control Plane back in the same step: the later one reads the column on
every networking create.

```sql
BEGIN;
ALTER TABLE project_quotas DROP COLUMN IF EXISTS max_network_objects;
COMMIT;
```

## 000052_chain_order_sent.sql

Rolling back removes the record of the orders sent to the chain's scheduler. An order whose workload ended before its
lease was recorded is then no longer looked up: its lease stays on the chain until the provider's Agent abandons it,
about 3 h 25 after the scheduling. Before the rollback, wait until this query counts no row, and roll the Control Plane
back in the same step, since the later one writes the column on every order:

```sql
SELECT count(*) FROM workloads WHERE state IN ('STOPPED', 'FAILED') AND lease_id IS NULL
  AND chain_order_sent_at IS NOT NULL AND lease_released_at IS NULL;
```

```sql
BEGIN;
ALTER TABLE workloads DROP COLUMN IF EXISTS chain_order_expires_after, DROP COLUMN IF EXISTS chain_order_sent_at;
COMMIT;
```
