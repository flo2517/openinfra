-- Idempotency keys for the other OpenStack-style creates (networks, subnets, ports, security groups and rules,
-- images). Scope names the create, so one key used for two kinds of resource names two rows. resource_id is not a
-- foreign key: the key row is written first, in the same transaction as its resource. See ADR-087.
CREATE TABLE IF NOT EXISTS openstack_create_keys (
    project_id uuid NOT NULL REFERENCES projects(project_id),
    scope text NOT NULL CHECK (scope IN ('neutron.network', 'neutron.subnet', 'neutron.port', 'neutron.security_group', 'neutron.security_group_rule', 'glance.image')),
    idempotency_key uuid NOT NULL,
    request_hash text NOT NULL CHECK (length(request_hash) = 64),
    resource_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, scope, idempotency_key)
);
