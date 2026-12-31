# Security groups on the OpenStack API

A security group sets which traffic a workload may send and receive. Its rules apply through a port: the
groups are attached to the port, and the port is bound to the workload.

- A workload whose port has no group, or only groups with no rule, has all its traffic denied, in both
  directions. Only a rule allows a new connection. Replies on an accepted connection pass without a rule.
- **A workload with no port bound to it has no security group rules at all**: nothing is filtered.
- Once a port is bound, IPv6 traffic is denied. Rules take IPv4 addresses only.

## Create a group and its rules

The OpenStack-compatible Networking API takes the groups and rules:

- `POST /v2.0/security-groups` creates a group.
- `POST /v2.0/security-group-rules` adds a rule to a group. A rule has the `security_group_id`, a
  `direction` (`ingress` or `egress`), a `protocol` (`tcp`, `udp`, `icmp` or `any`) and a
  `remote_ip_prefix`, an IPv4 address or range, which is required. `tcp` and `udp` also require
  `port_range_min` and `port_range_max`; `icmp` and `any` refuse them.
- `DELETE /v2.0/security-group-rules/{id}` removes one rule.

**Other fields are ignored, not refused.** A rule sent with `remote_group_id`, for example, is created without
it, and then allows everything its `remote_ip_prefix` covers. Read the rule in the answer to check it.

## Attach the groups to the workload

1. Create the port with `POST /v2.0/ports` (`network_id` and `subnet_id`). `security_groups` is ignored in
   this call.
2. Attach the groups with `PUT /v2.0/ports/{id}` and `security_groups`, the full list of group ids. Read the
   list back in the answer.
3. Bind the port with `PUT /v2.0/ports/{id}` and `device_id`, the workload's id.

The rules are read when the workload is deployed. Bind the port right after you order the workload: one that
is deployed before its port is bound runs with no rules. A rule, a group or a port that changes after the
deploy does not change a running workload. If you are not sure that the port was bound in time, stop the
workload and order it again.

## If the provider cannot enforce them

A provider enforces security groups only on a host with the kernel support for it. Before a workload with
groups starts, its Agent checks the host. A host that cannot enforce them **refuses the deploy before it
creates the container**. The Control Plane tries again a few times, then marks the workload failed. Nothing
runs, and nothing is metered.

Check the workload's status in the Control Plane after you order one. A failed status with a security group
refusal means the provider cannot enforce your rules. Order from another provider. Only if your
workload does not need rules, order it with no port bound.

## Money

The workload was never started, so nothing is metered. What comes back depends on how the lease was placed.
If it was placed on the chain, the chain rules apply: the stop returns the escrow at once, and the deposit is
burned only if you stop within the first 200 blocks after the order is scheduled (about 10 minutes at 3 seconds
a block). Do not wait for an abandon: anyone may abandon an unconfirmed lease only after 4096 blocks (about
3 hours 25 minutes), and an abandon leaves the escrow to be claimed later.

## Before you order

Ask the provider whether its hosts enforce security groups. The offer does not yet say so, so a refusal is the
way you learn it.
