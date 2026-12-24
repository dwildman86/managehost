# Country database

`country.bin.gz` is DB-IP's free "IP to Country Lite" database for 2026-12, in
ManageHost's compact form (see `src/Security/GeoIp.php`, `build()`).

- Source: https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz
- Licence: Creative Commons Attribution 4.0 International. **IP Geolocation by
  DB-IP** (https://db-ip.com). The threat map pages show this attribution.

The control server fetches the new month's file itself (`GeoIp::updateIfDue`,
from the worker's maintenance) into `paths.geoip`; this copy is only used until
then, or when that download can't be had. `mh geoip update` does it now.
