-- The cap on networking objects per project (networks, subnets, ports, security groups and rules together). A
-- create counts them under the project's quota row lock, so the cap holds under concurrent creates. Every existing
-- project gets the default, which a project with no quota row gets too (the code's defaultNetworkObjectCap).
ALTER TABLE project_quotas
    ADD COLUMN IF NOT EXISTS max_network_objects integer NOT NULL DEFAULT 500
        CHECK (max_network_objects > 0 AND max_network_objects <= 1000000);
