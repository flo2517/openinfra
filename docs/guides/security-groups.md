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

A rule sent with `remote_group_id`, `remote_address_group_id` or an `ethertype` other than `IPv4` is refused:
without that field it would allow more than you asked. Any other unknown field is ignored.

## Attach the groups to the workload

1. Create the port with `POST /v2.0/ports`: `network_id`, `subnet_id` and `security_groups`, the list of group
   ids. `PUT /v2.0/ports/{id}` with `security_groups` replaces the whole list later.
2. Bind the port with `PUT /v2.0/ports/{id}` and `device_id`, the workload's id. A port created with a
   `device_id`, or a server created with `networks` or `security_groups`, is refused: those fields do nothing there.

The rules are read once, when the workload is deployed. So bind the port right after you order the workload:

- A bind that comes too late is refused (409), and **the workload then runs with no rules**. Stop it and order
  it again.
- While a workload may be running, its port, the port's groups and the rules of those groups can't change: the
  API answers 409. Stop the workloads that use a group before you change its rules. What the API lists for a
  running workload is what its provider was given.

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
