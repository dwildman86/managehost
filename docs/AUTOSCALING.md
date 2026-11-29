# Autoscaling

A busy site can grow onto more PHP servers and shrink back when traffic falls. This is for the shared hosting side of the platform: a pool of shared servers takes extra load for whichever sites need it at the time.

## Setting it up

1. **Build a pool.** On each server that may take extra load, open its page and tick **In the autoscaling pool**. These servers are used by every customer's sites, unless a server is dedicated to one customer: then only that customer's sites grow onto it.
2. **Turn it on per site.** On the site's overview, use the **Autoscaling** card (administrators). The site must use git deployments, since every server it grows onto gets an identical release. For files written at runtime, put the site's shared paths on network storage (Deployments tab), or use object storage: see [STORAGE.md](STORAGE.md). With network storage, only pool servers that have it mounted are used.

| Setting | Default | Meaning |
| --- | --- | --- |
| Minimum servers | 1 | Never fewer (the site's own servers are never removed) |
| Maximum servers | 3 | Never more |
| Requests/min per server | 600 | Scale out above this average per server |
| CPU % per server | 150 | Scale out above this (100% = one core), all of the site's processes |
| p95 ms | off | Optional: scale out when the slowest 5% of responses take longer than this |
| Cooldown | 300 s | Time between changes |

## How it decides

The control server checks every autoscaled site once a minute, using each server's per-minute metrics. These are the same numbers as the site's Metrics tab.

- **Scale out** when the average per server over the last 3 minutes is above any threshold, up to the maximum.
- **Scale in** when, over the last 15 minutes, the remaining servers would stay under half of every threshold. Only servers the autoscaler added are removed, newest first.
- **One change at a time per site.** Nothing happens while a deployment, a server change or patching is under way, and the cooldown applies after every change.

## Adding a server

Adding a server is not instant, by design. The pool server with the most headroom is chosen: lowest load per core and memory, never one above 80% load, 85% memory or 90% disk. Then:

1. The site is installed on that server, out of rotation, with a fresh certificate on every server.
2. Variables, workers and Redis are applied. The new server's Redis joins as a replica.
3. Databases accept connections from it.
4. The live commit is deployed to every server.
5. Only then does it join the load balancer (or DNS).

This usually takes one to three minutes, depending on the build. Set thresholds so the site scales out before it is saturated: as a rule of thumb, around 60–70% of what one server can handle.

**Removing a server** takes it out of rotation first and deletes the site from it 30 seconds later.

Every decision, including *busy but at the maximum* and *busy but no pool server has room*, is shown on the Autoscaling card.

## Capacity planning

- Keep enough pool capacity for your busiest sites' maximums at the same time, or accept that some will wait for room (shown as *could not scale*).
- Pool servers are patched one at a time like every other server. A site's pool servers drain before patching, and the autoscaler pauses for that site meanwhile.
- New servers join the pool the usual way (`mh node add`, `install.sh --join`, approve), then get the pool tick.
- With Katapult set up, the pool grows by itself: when a busy site finds no room, a new pool server is created, enrols itself and joins within about 5–10 minutes, and is removed again once it has been empty for a while. See [KATAPULT.md](KATAPULT.md).
