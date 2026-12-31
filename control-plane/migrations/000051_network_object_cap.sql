-- The cap on networking objects per project (networks, subnets, ports, security groups and rules together). A
-- create counts them under the project's quota row lock, so the cap holds under concurrent creates. Every existing
-- project gets the default; a project with no quota row stays unbounded, as it is for storage.
ALTER TABLE project_quotas
    ADD COLUMN IF NOT EXISTS max_network_objects integer NOT NULL DEFAULT 500
        CHECK (max_network_objects > 0 AND max_network_objects <= 1000000);
