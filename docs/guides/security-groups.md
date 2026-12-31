# Security groups on the OpenStack API

A security group sets which traffic a workload may send and receive. Each port has the groups attached to
it, and a port with no group, or a group with no rule, denies all traffic in both directions. Traffic is
allowed only by an explicit rule.

## Create a group and its rules

The OpenStack-compatible Networking API takes the groups and rules:

- `POST /v2.0/security-groups` creates a group.
- `POST /v2.0/security-group-rules` adds a rule to a group. A rule has a direction (`ingress` or `egress`),
  a protocol, an optional port range and a `remote_ip_prefix`. No other fields are accepted.
- `DELETE /v2.0/security-group-rules/{id}` removes one rule.

Then attach the group when you create the port, with `security_groups` in the port body.

## If the provider cannot enforce them

A provider enforces security groups only on a host with the kernel support for it. Before a workload with
groups starts, its Agent checks the host. A host that cannot enforce them **refuses the deploy before it
creates the container**. The workload is marked failed, nothing runs, and nothing is metered.

Check the workload's status in the Control Plane after you order one. A failed status with a security group
refusal means the provider cannot enforce your rules. Order from another provider, or leave the groups out
only if your workload does not need them.

## Money

The workload was never started, so nothing is metered. What comes back depends on how the lease was placed.
If it was placed on the chain, the chain rules apply: the stop returns the escrow at once, and the deposit is
burned only if you stop within the first 200 blocks after the order is scheduled (about 10 minutes at 3 seconds
a block). Do not wait for an abandon: anyone may abandon an unconfirmed lease only after 4096 blocks (about
3 hours 25 minutes), and an abandon leaves the escrow to be claimed later.

## Before you order

Ask the provider whether its hosts enforce security groups. The offer does not yet say so, so a refusal is the
way you learn it.
