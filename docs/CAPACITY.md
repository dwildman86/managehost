# Capacity

The **Capacity** page (administrators) shows how full each server is getting and when it will run out, and administrators are emailed well before it does.

## What is measured

| Figure | From | One value a day |
| --- | --- | --- |
| Server disk | each server's minute heartbeat | the day's highest |
| Server memory | the heartbeat | the busiest hour's average |
| Server CPU | the heartbeat | the busiest hour's average |
| Site files | each site's metrics | the day's highest |
| Database size | each database server, hourly (tables and indexes) | the latest |

Busiest-hour averages show a peak that lasts rather than a moment's spike. Daily figures are kept for 400 days.

## Forecasts

A straight line through the last 30 days gives how fast each figure is growing and, where there is a limit, how many days are left until it reaches its level:

- disk: `alerts.disk_percent` (90%), and when it would be completely full;
- memory: `capacity.memory_percent` (90%);
- CPU: `capacity.cpu_percent` (80%).

A forecast needs at least a week of figures, and lines that don't fit them well (a disk that is cleaned out every few days, say) aren't forecast. The page also lists the sites and databases growing fastest, per month.

When a server is on course to reach a level within `capacity.warn_days` (30) days, administrators get an alert ("Disk on web-1 reaches 90% in about 23 days"), critical within 7 days. It clears itself when the trend changes.

```php
'capacity' => [
    'warn_days' => 30,
    'memory_percent' => 90,
    'cpu_percent' => 80,
],
```
