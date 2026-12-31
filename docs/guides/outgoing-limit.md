# Outgoing limit

Each container has an outgoing limit: the most it can send, in megabits per second, to the network.

- If your order sets an outgoing limit, that is your limit. It may not be above the provider's maximum.
- If your order sets none, the provider's default applies. It is 100 Mbit/s unless the provider has set another value.
- Traffic above the limit is dropped. Your usage counts what the container sent, including the traffic that was dropped, so you pay for it.

A limit of 100 Mbit/s holds at most about 12.5 MB per second of outgoing traffic. If your workload needs more, declare a higher limit in the order, within what the provider allows.
