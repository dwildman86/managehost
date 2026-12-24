#!/bin/sh
# Stamp every page's site.js and site.css links with a fingerprint of the file's contents
# (?v=…), so browsers fetch a changed file at once instead of keeping a cached copy for
# 30 days. Run it after editing assets/site.js, assets/site.css or assets/threat-map.js. Safe to run again.
set -eu
cd "$(dirname "$0")/.."
js=$(sha256sum assets/site.js | cut -c1-8)
css=$(sha256sum assets/site.css | cut -c1-8)
map=$(sha256sum assets/threat-map.js | cut -c1-8)
for f in *.html; do
  sed -i -E \
    -e "s#href=\"assets/site\.css(\?v=[0-9a-f]+)?\"#href=\"assets/site.css?v=$css\"#g" \
    -e "s#src=\"assets/site\.js(\?v=[0-9a-f]+)?\"#src=\"assets/site.js?v=$js\"#g" \
    -e "s#src=\"assets/threat-map\.js(\?v=[0-9a-f]+)?\"#src=\"assets/threat-map.js?v=$map\"#g" "$f"
done
echo "site.js?v=$js site.css?v=$css threat-map.js?v=$map"
