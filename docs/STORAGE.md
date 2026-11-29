# Storing web files when sites run on several servers

Autoscaling and high availability put a site on more than one PHP server at once. A request can land on any of them, so anything one server writes must be visible to the others, or must not matter. This page explains how ManageHost stores files today, what that means for your applications, and what we recommend.

## How files are stored today

| What | Where | Shared between servers? |
| --- | --- | --- |
| Application code | `releases/<id>/` on each server's local disk, built from the same git commit | Identical copies (every server builds the same release) |
| `.env` | `shared/.env` on each server, written by the platform | Identical copies |
| Shared paths (`storage`, `public/uploads`…) | `shared/` on each server's local disk | **No.** Each server has its own |
| Databases | The site's database server or cluster | Yes (one database, reached by every server) |
| Redis (cache, sessions, queues) | Replicated across the site's servers | Yes (one logical Redis) |
| Logs | `logs/` on each server | No; the log viewer reads each server separately |

Code is safe. Releases come from git, so a new server gets exactly the same files as the others. The risk is **files the application writes at runtime** into a shared path. An image uploaded through one server exists only on that server. When the site scales in and that server is removed, the file goes with it.

The panel warns about this on the site's Autoscaling card when its shared paths look like user content.

## Recommendation: keep servers stateless and put user files in object storage

This is how large PHP platforms run, and it is the most robust and cheapest choice with the Cloudflare account you already use:

1. **Code on local disk, from git.** This is already the case. Local NVMe gives OPcache and `stat()` calls their full speed.
2. **User uploads and generated files in S3-compatible object storage.** Our recommendation is **Cloudflare R2**:
   - no egress fees;
   - files can be served through your Cloudflare zones on a custom domain (`files.example.com`) with edge caching;
   - you already hold the account.

   Any S3-compatible store works equally well (AWS S3, Backblaze B2, Wasabi, or your provider's object storage).
   - Laravel: the `s3` filesystem disk (`FILESYSTEM_DISK=s3`, `AWS_ENDPOINT=https://<account>.r2.cloudflarestorage.com`, `AWS_USE_PATH_STYLE_ENDPOINT=true`).
   - Symfony: Flysystem with the AWS S3 adapter.
   - Plain PHP: the AWS SDK for PHP, or `league/flysystem-aws-s3-v3`.

   Use private buckets with signed URLs for anything that isn't public.
3. **Sessions and cache in Redis** (`SESSION_DRIVER=redis`, `CACHE_STORE=redis`), or in the database. Never in files: a user's next request may go to another server. Redis is now replicated, with automatic failover.
4. **Queues** on Redis, or in the database if a job must never be lost (Redis replication is asynchronous).
5. **Scratch files** (exports, image processing) in the release's temporary directory, deleted when the request ends. Anything that must outlive the request goes to object storage.
6. **Keep shared paths to things each server may keep privately:**
   - framework caches (`storage/framework`, `bootstrap/cache`, `var/cache`);
   - local logs;
   - `.env`.

With this, a new server is ready the moment its release is built, a removed server takes nothing with it, and backups of user files are handled by the object store's own durability and versioning.

### What the platform could add next

- **A bucket per site, provisioned automatically.** The control plane would create an R2 bucket and a token scoped to that bucket only, and publish `AWS_*` variables as managed secrets, as it does for Redis. This removes the setup step for every customer.
- **A public files hostname per site** through the same Cloudflare zone, cached at the edge.
- Optionally, a one-off copy of an existing site's `shared/` uploads into its bucket when it moves to object storage.

## When an application can't change: shared file systems

Some legacy applications write to disk and can't be changed quickly. These options mount a shared directory into each server's `shared/` path. **Never put code or `vendor/` on network storage**: OPcache and Composer's autoloader make thousands of `stat()` calls per request, and every one becomes a network round trip.

| Option | Good for | Watch out for |
| --- | --- | --- |
| **JuiceFS** (POSIX file system on top of S3/R2, metadata in Redis or MySQL) | The best fit for `shared/` uploads when an app must see a normal directory. Scales with the object store; can be made highly available (its metadata in our replicated Redis or MySQL) | One more component to run; first reads of a file are slower than local disk (it caches locally) |
| **NFS** (for example, your provider's file storage volumes) | Simple, familiar, good for modest write volumes | The NFS service is a single point of failure unless the provider runs it highly available. Latency on every file operation. File locking is weaker than local disk. See the note on `root_squash` below |
| **GlusterFS / CephFS** | Large self-managed clusters | Operationally heavy: worth it only with dedicated storage nodes and someone to run them |
| **lsyncd / rsync replication** | Mostly-read content changed in one place | Not suitable for uploads written on several servers: changes race, and deletes and conflicts get lost |

**About `root_squash`:** it only stops *root* on a client from acting as root on the share. ManageHost's site files belong to each site's own Linux user, not root, so an NFS volume with `root_squash` can still hold a site's `shared/` uploads. That needs two things:

1. **The same numeric user ID for a site on every server.** Today each server assigns the next free ID. A fixed scheme (for example, `100000 + site id`) is a small change and a prerequisite for any shared POSIX storage.
2. **The platform must not chown files on the share as root.** Directories on the share would be created as the site user, the same way `.env` and shared paths already are.

If you want this route, these are the two changes to make first.

## Summary

- **Recommended:** git releases on local disk, user files in R2 (or any S3-compatible store), sessions, cache and queues in Redis or the database. Fully autoscalable, nothing to synchronise.
- **For apps that can't change yet:** JuiceFS on R2 for `shared/` uploads. NFS works too, with fixed user IDs, but it is a single point of failure unless the volume itself is highly available.
- **Avoid:** code on network storage, file-based sessions, and relying on per-server uploads once a site autoscales.
