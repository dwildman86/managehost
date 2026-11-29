# Importing SQL files from the browser

Administrators can import a `.sql` or `.sql.gz` dump into a database from the panel: *Databases → ⋯ → Import SQL file…*. Files up to 20 GB work by default (`imports.max_bytes`).

## How a large file gets there

```
browser ──4 MiB pieces──▶ panel (control server) ──▶ /var/lib/managehost/imports/<id>.upload
                                                        │
                       database.import job ◀────────────┘  (on the server that holds the database)
                               │
          (a node) download over HTTPS with a one-time token, from its own address only
                               │
          read in 1 MiB blocks · gunzip on the fly · filter lines ─▶ mysql (temporary user, this database only)
```

- **Uploaded in pieces.** Cloudflare refuses request bodies over 100 MB (Free and Pro plans), and the panel accepts 8 MB per request. So the browser sends the file in 4 MiB pieces, in order. Each piece is written at the offset the server says it has reached. A dropped connection is retried with back-off. If the page is closed, reopening it and choosing the same file carries on from where it stopped. The page warns before you leave mid-upload.
- **Disk:** the control server needs the file's size plus 1 GB free, checked before the upload starts. A node needs the file's size plus 512 MB to hold its copy.
- **The import runs as a job** on the server that holds the database, so it carries on after you close the page. A node fetches the file from the panel with a token sealed to its own key, valid only from its address and only while the import is waiting. Downloads resume if interrupted.
- **Progress** (bytes of the file read, statements run) shows live on the import page and is kept in the import history. The job log has the details.

## What is run, and as whom

- **A temporary MySQL user** is created with privileges on the target database only, used for the import, and dropped afterwards. A dump cannot read or change any other database.
- **Lines dropped:** `USE`, `CREATE DATABASE` / `SCHEMA` and `DROP DATABASE` / `SCHEMA`, so everything goes into the chosen database whatever the dump's original name. Also `SET @@SESSION.SQL_LOG_BIN` and `SET @@GLOBAL.GTID_PURGED`: these would stop the import replicating to a standby, or break replication. Multi-line `GTID_PURGED` lists are skipped to their end.
- **`DEFINER=` clauses are stripped,** and the views, triggers, routines and events created are then given to the database's own user. They keep working once the temporary user is gone.
- **Functions:** `log_bin_trust_function_creators` is switched on for the import (binary logging is on for replication), then restored.
- **Gzip** is detected by content, not by name. Concatenated gzip members are handled. A truncated or corrupt `.gz` stops the import with an error rather than importing part of it silently.
- **Errors:** the import stops at the first SQL error and reports it with its line number (for example `ERROR 1064 (42000) at line 2214`). What ran before the error stays. Tick **Empty the database first** to retry cleanly: it drops every table, view, routine and event in the database before importing.

Import one database's dump at a time. With its `CREATE DATABASE` and `USE` lines removed, a dump of several databases would be merged into one.

## Good to know

- One import per database at a time.
- While an import runs, other jobs for that server (deploys, for example) wait their turn. Schedule very large imports for a quiet moment.
- Uploads are deleted once the import finishes, fails or is cancelled. Abandoned uploads are cancelled and deleted after a day.
- On a database cluster the import runs on the primary and replicates to the standby like any other write.
- Every step is in the audit log: start, submit, cancel.
