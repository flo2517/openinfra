# Volumes

A volume holds a container's data on one provider, beyond the lease that wrote it:

```bash
tenantctl submit ... --volume <volume-uuid>:</mount/path>
```

The provider's Agent creates it for your account, and only your leases on that provider can mount it
(a container only, not a VM, function or database).

## How long it is kept

This also covers a volume made through the Control Plane's volume API: its answers say so in
`openinfra:data_retention`, and its record stays there after the data is gone.

**A volume is erased 7 days after your last lease that mounted it is over**, whether you stopped the
lease or it reached its end block. The data cannot be recovered.

- **Copy your data out before you stop the lease or it ends.** Afterwards you reach the volume only
  through a new lease on the same provider, and you cannot choose that yet: a lease that lands on
  another one starts with an empty volume of the same id, and the first one is still erased.
- A new lease that does land on the same provider and mounts the volume keeps it: the count starts
  again when that lease is over.
- While a lease that mounted it is still running, it is kept, even if its container is stopped.
- Once erased, its id is refused: use a new one.

The count starts when the provider's Agent sees on the chain that the lease is over, and it is never
shorter than 7 days. It can be longer, for instance while the Agent cannot read the chain.
