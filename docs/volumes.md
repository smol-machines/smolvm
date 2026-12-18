# Volumes

Besides host directories (`-v HOST:GUEST[:ro][:uid=N[,gid=N]]`, where `uid=`/`gid=`
make the guest user own every file that records no owner of its own, so a host
directory belongs to that user without a `chown`), a volume can be an S3 bucket
or a staged copy of a host directory. Linux workers also support named disks.

## Named disks on Linux workers

On a trusted Linux worker with a running Mighty node, point SmolVM at its
directory. Use a new SmolVM profile without a standalone volume store.
Only the node needs the storage executable and bucket credentials.

```bash
smolvm config volumes --dir /var/lib/mighty
smolvm machine create --name agent --volume-namespace team -v project:/work
smolvm machine start --name agent
```

The [Mighty SDK](../crates/mighty-sdk) sends control requests over the local
`ctl.sock`. Guest disk I/O goes directly to the device or NBD socket. Branches
and restores use the node to clone snapshots. The node must support `clone`,
`check-store` and `usage-by-namespace`. Upgrade workers before clients.

The control socket has node-wide privileges. Restrict it to trusted host
processes, enforce tenant namespaces in the supervisor and never mount the
socket in a guest. A host configured with `--store` can still start its own
standalone engine if no daemon is running.

## S3 buckets

`-v s3://BUCKET[/PREFIX]:/PATH[:ro]` mounts an S3-compatible bucket in the
machine's container. The agent mounts it itself; the image needs no FUSE
tools. The machine needs `--net`.

Credentials and endpoint come from the machine's `-e`, not the host
environment: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`,
`AWS_REGION` (default `us-east-1`) and `AWS_ENDPOINT_URL` for R2, MinIO and
others. Requests are path-style. Without a key pair the bucket is read
anonymously.

```sh
smolvm machine run --image alpine --net \
  -e AWS_ACCESS_KEY_ID=… -e AWS_SECRET_ACCESS_KEY=… \
  -e AWS_ENDPOINT_URL=https://<account>.r2.cloudflarestorage.com \
  -v s3://my-bucket/datasets:/data:ro -- ls /data
```

A missing bucket or bad credentials fail the start. POSIX gaps and caching are
in [limitations.md](limitations.md#s3-mounts).

## Staged mounts

`-v HOST:GUEST:staged` copies `HOST` to the machine's disk on first boot, and
the workload runs on that copy without a virtiofs round trip per file.
`smolvm machine sync`, `POST /api/v1/machines/{name}/sync`, a graceful stop and
the end of `machine run` write it back.

```sh
smolvm machine create --name dev --image alpine -v ./repo:/work:staged
smolvm machine sync --name dev
```

Sync mirrors the copy onto the host: host files missing from the copy are
deleted, and host edits made after first boot are overwritten. Edit the source
only through the machine. A branch's staged copies do not sync back.
