# Database high availability

A **database cluster** is a primary MySQL (Percona Server) node and a standby node holding a live copy of it. When the primary fails, the standby takes over, and applications follow without any configuration change.

## How it fits together

```
 app on any server ──▶ 127.0.0.1:1330N (local endpoint, HAProxy) ──▶ current primary :3306
                                                                       │ GTID replication (TLS)
                                                                       ▼
                                                                     standby (read-only)
```

**Clone, then replicate.**
- The standby is seeded with MySQL's clone plugin: an exact physical copy of the primary, users included.
- It then follows the primary with GTID auto-positioning over TLS.
- It is `super_read_only`, so nothing but replication can write to it.

**A stable endpoint.** Every server that runs a site using the cluster (and every member) runs a small HAProxy under Supervisor:
- It listens on `127.0.0.1:<13300 + cluster id>` and forwards to whichever server is primary.
- Sites get `DB_HOST=127.0.0.1` and `DB_PORT=<that port>` as platform-managed variables. These never change, so even apps that cache configuration (`config:cache`) are unaffected by a failover.
- Sites on several servers whose databases aren't in a cluster get the same kind of endpoint, on `23300 + server id`, pointing at the one database server (see [CLUSTER.md](CLUSTER.md#serving-a-site-from-several-servers)).
- When the primary changes, open connections to the old one are closed, so apps reconnect to the new one. Queue workers are restarted.

**Where databases go.** A site's databases are created on its first server. When that server is in a cluster, they go on the cluster's current primary.

**Access.** Database users are allowed from every server running the site, and the firewall on each member opens MySQL to those servers only.

## Creating a cluster

On **Database HA → New cluster**, pick a primary node and a standby node. The rules:

- **Nodes only.** The control server holds the panel's own database (users, 2FA secrets, the job queue) and is never cloned.
- **Same customer.** Both servers must be shared, or both dedicated to the same customer, because the standby holds a full copy of everything on the primary.
- **An empty standby.** The standby must hold no databases of its own: cloning replaces its data.

The primary gets:
- GTIDs switched on online, with no restart;
- the clone plugin;
- a replication account for the standby's address only;
- MySQL in the firewall opened to the standby.

The standby is then cloned (MySQL restarts itself once) and starts replicating.

## Switchover (planned)

**Switch over** swaps the roles with no lost transactions:

1. The primary is fenced (`super_read_only`). Writes pause from here.
2. The standby waits until it has applied exactly the primary's GTID set, then is promoted.
3. Every endpoint is repointed and the old primary starts following the new one.

The write pause is usually under a second or two.

Patching a cluster's primary does a switchover first automatically, so updates and reboots cost no database downtime.

## Failover (unplanned)

The control server's heartbeat monitor fails over automatically when **both** of these are true:

- **The primary is unreachable.** Either the server stopped reporting, or MySQL on it is down, for longer than the failover delay (90 s by default).
- **The standby is safe to promote.** It is reporting, its SQL thread is running, and it was no more than the maximum lag (30 s by default) behind when last measured.

The standby applies everything it received, is promoted, and endpoints are repointed. The old primary is marked **failed**, and its highly available sites are taken out of rotation on it.

**Fencing.** Async replication can't make two writable primaries safe, so the platform makes sure that never happens:

- **Lease.** A primary that cannot report to the control server for half the failover delay makes itself read-only. By the time the standby is promoted, the old primary is already refusing writes. If it regains contact and is still the primary, the fence is lifted.
- **Returning primaries.** A failed primary that reappears is fenced by its own heartbeat straight away.
- **Rejoin.** It then **rejoins** automatically as a standby, with a fresh clone of the new primary. Any writes it took that never replicated are discarded.
- **No flapping.** There's no automatic failover again within 10 minutes of the last one.

Heartbeats run in their own service (`managehost-heartbeat`, every 5 s). On the control server, control-plane jobs run separately from the server's own site jobs (`managehost-worker` and `managehost-agent`). A long build never delays a failover.

## What to expect

- **Data loss:** replication is asynchronous. In an unplanned failover, transactions committed on the primary in the last moment before it died, and not yet received by the standby, are lost. Typically this is under a second of writes. Switchovers lose nothing.
- **Downtime:** about the failover delay plus a few seconds for an unplanned failure (90 s by default; it can be as low as 30 s). For a switchover, a pause of a second or two.
- **One standby per cluster.** If the standby fails too, the cluster runs on its primary alone (shown as *degraded*) until a standby rejoins.
- **Redis** has its own replication across the servers serving a site (see [APPLICATIONS.md](APPLICATIONS.md#redis-high-availability)).
- **Isolated failures:** if a primary is cut off from the control server but its own worker or heartbeat is down too, it can't fence itself. Writes it takes in that state are discarded when it rejoins. Keep the heartbeat service running (it restarts automatically).

## Manual controls

The cluster page has:

- **Switch over**;
- **Fail over to this** on a standby (promotes without waiting; use only when the primary is really gone);
- **Rejoin** on a failed member;
- the failover delay, maximum lag and automatic on/off;
- **Dissolve**. The standby stops replicating and keeps its copy; sites are pointed at the primary directly.
