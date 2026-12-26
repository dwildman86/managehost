# Country and network databases

`country.bin.gz` is DB-IP's free "IP to Country Lite" database for 2026-12, in
ManageHost's compact form (see `src/Security/GeoIp.php`, `build()`).

- Source: https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz
- Licence: Creative Commons Attribution 4.0 International. **IP Geolocation by
  DB-IP** (https://db-ip.com). The threat map pages show this attribution.

The control server fetches the new month's file itself (`GeoIp::updateIfDue`,
from the worker's maintenance) into `paths.geoip`; this copy is only used until
then, or when that download can't be had. `mh geoip update` does it now.

`asn.bin.gz` and `asn-names.json.gz` are DB-IP's free "IP to ASN Lite" database
for 2026-12 (network number for each range, and each network's name), in the
form `src/Security/AsnDb.php` reads and the WILDYE firewall loads (`MHASN1`).

- Source: https://download.db-ip.com/free/dbip-asn-lite-2026-12.csv.gz
- Licence: Creative Commons Attribution 4.0 International, as above.

They are refreshed monthly the same way (`AsnDb::updateIfDue`). Tor exits come
from https://check.torproject.org/torbulkexitlist every six hours
(`TorExits::updateIfDue`) and aren't bundled.
