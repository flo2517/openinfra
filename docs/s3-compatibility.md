# S3 compatibility

`tenantctl s3 serve` offers a subset of the S3 API over OpenInfra object storage ([ADR-068 §8](adr/068-storage-nodes-and-encrypted-objects.md), [ADR-055 §5](adr/055-object-and-block-storage.md), issue #58). It runs **on your machine** and binds a loopback address only, because an S3 client sends plaintext: the gateway encrypts it before anything leaves. It is not a service to share or to expose.

## Run it

```bash
tenantctl s3 credentials --out s3.credentials
tenantctl s3 serve --credentials s3.credentials --buckets ./buckets \
  --root root.seed --key storage.key --chain http://127.0.0.1:9944 \
  --nodes <account>@<host>:<port>,<account>@<host>:<port>,<account>@<host>:<port>

export AWS_SHARED_CREDENTIALS_FILE=$PWD/s3.credentials AWS_DEFAULT_REGION=us-east-1
aws --profile openinfra --endpoint-url http://127.0.0.1:9000 s3 cp report.pdf s3://docs/report.pdf
```

`root.seed`, `storage.key` and the nodes are those of the [tenant guide](../deployments/object-storage.md). Pass `--profile` explicitly: `AWS_ACCESS_KEY_ID` in the environment otherwise wins over `AWS_PROFILE`.

**Back up `./buckets`.** Each bucket is one index file holding the only copy of its objects' wrapped keys.

## Client settings

Multipart upload is not supported, and most clients switch to it (and to ranged downloads) above 8 MiB. Raise the threshold to the object limit:

```ini
# ~/.aws/config
[profile openinfra]
request_checksum_calculation = when_required
s3 =
  multipart_threshold = 256MB
```

The first line is for the AWS CLI 2, whose uploads otherwise use the chunked encoding, which answers `501`.

- Use path-style addressing with an IP address or `localhost`. Clients do this by themselves for an IP endpoint.
- Tried with boto3 and the AWS CLI 1.46. Other clients are untested.

## Operations

| Operation | Support |
|---|---|
| `PutObject` | One part, up to 256 MiB. Replaces an object of the same key. |
| `GetObject` | Whole object. It is downloaded and verified before the first byte is answered. |
| `HeadObject`, `DeleteObject` | Yes. Deleting an absent key succeeds. |
| `ListObjectsV2` | `prefix`, `max-keys` (at most 1000), `continuation-token`, `encoding-type=url`. **No `delimiter`**, so `aws s3 ls` needs `--recursive`. |

Every other operation answers `501 NotImplemented`, including:

- multipart upload, `CopyObject`, `DeleteObjects`;
- bucket operations: create, delete, head, list;
- `ListObjects` (version 1);
- byte ranges and conditional requests;
- versioning, ACLs, policies, tagging, object lock, lifecycle, CORS, website hosting;
- user metadata (`x-amz-meta-*`), server-side encryption headers, storage classes, `Content-Encoding`, `Cache-Control`, `Content-Disposition`, `Expires`;
- streaming signatures (`STREAMING-*` payloads).

Presigned URLs are refused (`403`).

## Where it differs from S3

- **ETag** is the identifier of the ciphertext (a Merkle root), not an MD5 of your data. A client that compares it with an MD5 fails.
- **Content type** is not kept: every object is `application/octet-stream`.
- **Buckets** need no creation. A name that is valid for S3 exists, empty until something is put in it. Bucket names are local to your `--buckets` directory.
- **Durability** is that of [the storage layer](../deployments/object-storage.md): three copies, two needed for a success, **no retention promise**.
- **Writes** to one bucket run one at a time.
- **Checksums** sent with an upload (CRC32, CRC32C, CRC64NVME, SHA-1, SHA-256) are verified. None is returned on a download.
- The plaintext of a download passes through a private temporary directory under `--buckets`, deleted (not overwritten) after the answer. A gateway that is killed leaves it until the next start.
- **The signature does not always cover the body.** A body whose SHA-256 the client signs is verified, as is every checksum sent with it, but `UNSIGNED-PAYLOAD` is accepted, as AWS clients use it for some uploads. Whoever captures such a signed request on your machine can send it again with another body for 15 minutes. Run the gateway on a machine whose other users you trust, and keep it running while clients use its port.
