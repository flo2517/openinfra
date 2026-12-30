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

None: boto3 and the AWS CLI (1 and 2) work at their defaults, with multipart uploads and ranged downloads.

- Use path-style addressing with an IP address or `localhost`. Clients do this by themselves for an IP endpoint.
- Tried with boto3 1.45 and the AWS CLI 1.46 and 2.44. Other clients are untested.

## Operations

| Operation | Support |
|---|---|
| `PutObject` | Up to 256 MiB. Replaces an object of the same key. |
| `CreateMultipartUpload`, `UploadPart`, `CompleteMultipartUpload`, `AbortMultipartUpload` | The parts make one object of at most 256 MiB. See [Unfinished uploads](#unfinished-uploads). |
| `GetObject` | Whole object, or one byte range; `If-Match`. What is asked is downloaded and verified before the first byte is answered. |
| `HeadObject`, `DeleteObject` | Yes. Deleting an absent key succeeds. |
| `ListObjectsV2` | `prefix`, `delimiter=/` (common prefixes), `max-keys` (at most 1000), `continuation-token`, `encoding-type=url`. Any other delimiter answers `501`. |
| `ListBuckets` | The buckets something was put in. A bucket's date is that of the last change of its index. |

Every other operation answers `501 NotImplemented`, including:

- `CopyObject`, `UploadPartCopy`, `DeleteObjects`;
- `ListParts`, `ListMultipartUploads`;
- bucket operations: create, delete, head;
- `ListObjects` (version 1);
- several ranges in one request, and conditional requests other than `If-Match` on `GetObject`;
- versioning, ACLs, policies, tagging, object lock, lifecycle, CORS, website hosting;
- user metadata (`x-amz-meta-*`), server-side encryption headers, storage classes, `Cache-Control`,
  `Content-Disposition`, `Expires`, and any `Content-Encoding` but `aws-chunked`;
- signed chunked bodies (`STREAMING-AWS4-*` payloads).

Presigned URLs are refused (`403`).

## Unfinished uploads

The parts of a multipart upload wait in `./buckets/.uploads`, encrypted, until the upload is completed or
aborted; they survive a restart of the gateway. At most 64 uploads are open and their parts take at most
1 GiB; a part is also refused when the disk has no room to finish the upload. An upload untouched for 24
hours is removed. Nothing there needs backing up. Run one gateway per `--buckets` directory.

## Where it differs from S3

- **ETag** identifies the ciphertext (a Merkle root, or a hash of it for an object with a ciphertext per holder, ADR-080), not an MD5 of your data. A client that compares it with an MD5 fails.
- **Content type** is not kept: every object is `application/octet-stream`.
- **Buckets** need no creation. A name that is valid for S3 exists, empty until something is put in it. Bucket names are local to your `--buckets` directory.
- **Durability** is that of [the storage layer](../deployments/object-storage.md): three copies, two needed for a success, **no retention promise**.
- **Writes** to one bucket run one at a time.
- **Checksums** sent with an upload (CRC32, CRC32C, CRC64NVME, SHA-1, SHA-256) are verified. None is returned on a download.
- The plaintext of a download passes through a private temporary directory under `--buckets`, deleted (not overwritten) after the answer. A gateway that is killed leaves it until the next start.
- **The signature does not always cover the body.** A body whose SHA-256 the client signs is verified, as is every checksum sent with it, but `UNSIGNED-PAYLOAD` is accepted, as AWS clients use it for some uploads. Whoever captures such a signed request on your machine can send it again with another body for 15 minutes. Run the gateway on a machine whose other users you trust, and keep it running while clients use its port.
