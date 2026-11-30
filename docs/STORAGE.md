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

## Network file storage (NFS, e.g. Krystal File Storage): built in

A site's shared paths can live on an NFS volume mounted on every server. Uploads are then identical wherever a request lands, which is what autoscaling and multi-server sites need. It works with `root_squash`, because the platform never touches the share as root:

- **Fixed user IDs.** Every site's Linux user has the same numeric ID on every server: `100000 + site id`.
  - New sites get it automatically.
  - Older sites are renumbered when they move to network storage, or all at once with `sudo mh sites fix-uids` on each server.
- **Everything on the share is done as the site user:**
  - creating the site's folder (`<mount>/<site user>/`);
  - copying existing files across;
  - writing `.env`-adjacent data;
  - backups and restores (read and written as the site user);
  - purging on site deletion.

  The tests check that nothing on the share ends up owned by root.
- **Permissions on the share:**
  - The site's folder is `0711`: other sites can't list it.
  - Shared paths under the web root (for example `public/uploads`) are world-readable, because nginx can't rely on group membership over NFS. Those files are public over HTTP anyway.
  - Every other shared path (`storage`, …) is `0700`, private to the site.
- **Mounted inside the site's home, so SFTP works too.**
  - The site's folder on the share is bind-mounted at `<home>/network` on every server.
  - Each shared path is a *relative* link into it, for example `shared/public/uploads -> ../../network/public/uploads`. Relative links resolve the same for PHP and nginx, and for SFTP inside its chroot (whose root is the site's home).
  - So files uploaded through the application *and* files dropped into `shared/public/uploads` over SFTP are written straight onto the share, as the site user. Over SFTP they are world-readable (umask `0022`), so nginx can serve them. Locally, the `2750` folders still keep other users out.
  - **Checked mount:** the folder on the share belongs to the customer, so after mounting, the agent checks the kernel's mount table. What's mounted must be exactly `<mount>/<site user>` on the storage's filesystem, owned by the site's user, or it is unmounted again. A link swapped in for the folder is refused.
  - **If the bind is missing** (storage down at boot), `network/` is an empty root-owned folder: writes fail rather than going to local disk unnoticed. The agent re-creates missing binds every minute once the storage answers. It also converts links made by older versions into relative ones.
  - **Removing a site** unmounts first, so neither the archive of its home nor the deletion of its home ever goes through the share.
- **Kept local:** code (releases), `.env` and caches stay on each server's local disk.
- **The local copy is kept.** When a site switches, its existing local files are copied to the share once. The local copy stays as `shared/.local-<path>-<time>` until you delete it.

### Setting it up

1. **Create the volume** in Krystal (File Storage) on the same network as your servers. Ask for (or set) the export's root directory to be mode `1777` (or `1733`). Site users create their own folders in it; root can't, because of `root_squash`.
2. **Mount it** on every server that serves sites:

   ```bash
   sudo mh storage mount --source=<nfs-server>:/<export> --path=/mnt/managehost-files
   ```

   This installs `nfs-common`, adds the mount to `/etc/fstab` (`hard,noatime,_netdev,nofail`) and mounts it. It then reports the file system, whether `root_squash` is on, and whether site users can create their folders. `sudo mh storage check` repeats the checks.
3. **Tell the panel where it is.** On each server's page, set *Network storage mount point* (for example `/mnt/managehost-files`). The heartbeat shows *Mounted* / *Not mounted* from then on.
4. **Switch a site.** On the site's **Deployments** tab, set *Where shared paths live* to **Network file storage**. Every server serving the site must have the storage mounted. The site's user is renumbered if needed and the live commit is redeployed; the build moves the shared paths across.

From then on, servers added to the site, by hand or by autoscaling, must have the storage mounted. The autoscaler only picks pool servers that do.

### Things to know

- **Availability.** The NFS service becomes part of the site's availability: if it stops answering, uploads and anything else in shared paths stall. Krystal runs the service; ask what redundancy it has. Code still runs from local disk, so pages that don't touch shared files keep working.
- **Mount options.** The `hard` option makes PHP wait for the storage to come back rather than see errors and corrupt files.
- **Performance.** Keep only user files in shared paths, never `vendor/`, caches or sessions. Network round trips are cheap for uploads and expensive for thousands of small reads.
- **Switching back to local disk isn't automatic,** to avoid silently splitting the files again.
- **Backups** of a site now include its shared paths (from the share, read as the site user). Before this release they included only `public/`, so git-deployed sites' uploads weren't in their backups.

### Sites without git: the whole public folder

A site that isn't deployed from git (files uploaded straight into `public/` over SFTP) can keep its **whole `public/` folder** on network storage. On the site's **Overview**, an admin presses **Move files to network storage**:

1. The site's folder on the share is created and mounted at `<home>/network` (the same checked bind mount as above).
2. `public/` is copied across with its owners and permissions. File counts are compared, and nothing switches if the copy is short.
3. `public` becomes the relative link `network/public`. nginx, PHP and SFTP (inside its chroot) all follow it, so every upload, whether code, images or anything else, lands on the share.
4. The local copy is kept as `<home>/.public-local-<time>` until you delete it.

**Privacy is kept as on local disk:** files stay owned by the site's user with group `www-data` and `2750` folders. Another site's user can't read them, which matters because `public/` usually holds config files with database passwords. Root has to keep its identity on the share to set that group, so **this mode needs an export without `root_squash`**. The move checks that first and refuses with a clear message if root is squashed. Git deployments work either way.

**Things to know:**
- PHP code is read over NFS on each request, so pages are a little slower than from local disk; OPcache keeps the compiled code in memory and absorbs most of it. For busy sites, git deployments (code on local disk, uploads on the share) are faster.
- **Backups** archive the network copy, and a restore swaps it on the share, keeping the link.
- Connecting a git repository to such a site isn't supported; create a new site for the git version.
- Moving back to local disk isn't automatic. The local copy from before the move is there if you need it.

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

1. **The same numeric user ID for a site on every server.** In place since 0.9: `100000 + site id`.
2. **The platform must not chown files on the share as root.** In place: everything on the share is done as the site user.

Both are now in place (see *Network file storage* above).

## Summary

- **Built in:** NFS network storage for shared paths (Krystal File Storage works, `root_squash` included), with fixed user IDs per site.
- **Also recommended for new code:** git releases on local disk, user files in R2 (or any S3-compatible store), sessions, cache and queues in Redis or the database. Fully autoscalable, nothing to synchronise.
- **For apps that can't change yet:** JuiceFS on R2 for `shared/` uploads. NFS works too, with fixed user IDs, but it is a single point of failure unless the volume itself is highly available.
- **Avoid:** code on network storage, file-based sessions, and relying on per-server uploads once a site autoscales.
