# API Contracts - Scheduler

> The network RPC source of truth is `protocol/proto/`. JSON examples in this document are explanatory and must not be used to generate service types.

## Scheduler API (Control Plane)

### POST /schedule
**Request:**
```json
{
  "workload_id": "uuid",
  "profile": "compute_intensive | memory_intensive | storage_intensive | latency_sensitive",
  "requirements": {
    "cpu": 4,
    "ram_mb": 8192,
    "disk_gb": 50,
    "max_latency_ms": 100
  },
  "max_price": 0.10
}
```
**Response:**
```json
{
  "node_id": "0x...",
  "deployment_token": "jwt_token",
  "score": 0.92
}
```

## Provider Registration and Heartbeats

The Agent calls `openinfra.controlplane.v1.ControlPlaneService` using mTLS. Join uses `BeginJoin` and `CompleteJoin`; liveness uses `ReportHeartbeat`. See [Provider Join and Heartbeat Protocol v1](protocol/provider-join-v1.md).

The Control Plane calls `openinfra.agent.v1.ProviderAgentService` for inventory, challenges, deployment, stop, status, health, and metrics. No bearer deployment token is defined in v1.

## Workload API

`SubmitWorkload` accepts an idempotency UUID, a `WorkloadDefinition`, and an OCI image pinned with a lowercase SHA-256 digest. A successful response means only that PostgreSQL durably contains the request in `WORKLOAD_STATE_REQUESTED`; it does not imply scheduling or deployment. Retrying the same request ID and payload returns the same workload, while reusing it with another payload fails.

The dashboard's `POST /api/v1/my/workloads` takes an optional `request_id` (a UUID). With one, the same owner who sends the same id and the same order gets the workload the first call created; the same id with another order is refused with 409 and no workload is returned; another owner's id never finds this owner's workload. The dashboard form keeps its id across a timeout or a lost answer and sends a new one only after a successful submission or when the order changes. A client that sends no `request_id` keeps the previous behaviour: every call creates a new workload.

`GetWorkload` returns the authoritative persisted state. `provider_id`, `lease_id`, and `container_id` remain empty until their corresponding scheduler, finalized blockchain, and Provider Agent confirmations have been committed. The dashboard displays this same projection.

`StopWorkload` accepts a new idempotency UUID and a workload UUID. Only a running workload enters `STOPPING`. `STOPPED` is committed after the Agent confirms the exact Docker container is no longer running and the corresponding on-chain lease is `Completed` at a finalized head. Reusing the same request is safe; a competing request while stopping is rejected. A stop that keeps failing past the Control Plane's retry cap ends `FAILED`: its container is stopped again when its provider answers, and its lease is ended unless the lease has an escrow. If the Agent confirmed the stop and the chain has no such lease at the last try, the stop ends `STOPPED`.

## OpenStack-style creates: `Idempotency-Key`

`POST` to create a server (Nova) or a volume (Cinder) takes an optional `Idempotency-Key` header, a UUID (ADR-087).
With a key, a repeat of the same create returns the first answer and takes no new quota. The same key with another
request is `409`. Without a key, each call creates a new resource, as before. A key that is not a UUID is `400`.

## Blockchain Bridge API

### GET /reputation/{node_id}
**Response:**
```json
{
  "compute": 0.95,
  "storage": 0.80,
  "network": 0.90,
  "availability": 0.99
}
```

### POST /reputation/update
**Request:**
```json
{
  "node_id": "0x...",
  "workload_id": "uuid",
  "metrics": {
    "success": true,
    "perf_ratio": 1.05,
    "uptime_during_task": 1.0
  }
}
```
