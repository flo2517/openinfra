# Image layers: what the Agent accepts

Scope: the unpacked-size check that runs on every image layer before Docker reads it (FN13, ADR-077).
The rules are enforced in `provider-agent/crates/agent-core/src/layer_fetch.rs`.

A layer is refused unless it has one of the two shapes below. A refused layer is not unpacked: the fetch fails with the reason the check gives.

## Accepted shapes

- **One gzip stream** with nothing after it. The content must be a plain tar archive.
- **A plain tar archive**, not starting like a compressed stream (no gzip, bzip2, xz, zstd or lz4 magic).

Inside a tar archive:

- Entries are regular files, directories, hard links, symbolic links, PAX extended headers
  (`x`, `g`) and GNU long-name headers (`L`, `K`). Any other entry type is refused.
- PAX records may carry only names, links and times: `path`, `linkpath`, `mtime`, `atime`,
  `ctime`, `uid`, `gid`, `uname`, `gname`, `comment`, `hdrcharset`. A record that gives a size or a
  sparse map is refused.
- Directories, hard links and symbolic links carry no data.
- A regular file's name does not end in `/`.
- The archive ends with its two zero blocks, and only zero bytes follow them.
- The size of a layer is the sum of its regular files' sizes. The image is refused if the sum of its
  layers passes the unpacked limit (`OPENINFRA_AGENT_IMAGE_UNPACKED_BYTES`, 10 GiB by default, set in
  the Agent). The number of entries is bounded (100,000 by default, `OPENINFRA_AGENT_IMAGE_LAYERS_MAX_ENTRIES`).

## Disk room

The unpacked layers go to Docker's data root, which the Agent reads from Docker. Before a download,
the layer folder must hold the image's compressed bytes above the disk floor. After the download, the
exact unpacked size plus the compressed copy Docker keeps must fit above the floor of Docker's disk,
less what other downloads and pulls hold. That room is held until the pull has ended.

- A room that is short now is a retry: the image waits for other pulls, and idle layers of ended or
  retried leases on the same disk are given back first.
- An image that can never fit above the floor of the disk is refused for good.
- The unpacked limit is the setting itself, not the room: a layer that unpacks past it is refused for good.

## Extended attributes are refused

A layer with extended attributes (PAX records `SCHILY.xattr.*`, or the equivalent from other tools)
is refused with the reason "a layer carries extended attributes, which are refused". This is on
purpose: a file capability inside a tenant's image would grant a privilege by accident. It follows
ADR-057 Amendment 1, which refuses extended attributes for snapshots too.

To build an image the Agent accepts, do not add extended attributes to its files. Most builders do
not add them unless the build copies files with them (for example a `setcap` step or a copy that
keeps attributes). Remove such a step, or set the capability in the workload instead.

## Limits of this check

- It counts what the layer writes, and it does not inspect the files' contents.
- It does not check the image's manifest or config; those are checked by the digest pin.
- The unpacked limit is an Agent setting, not a per-image exception. Raising it changes every image the
  Agent accepts.
