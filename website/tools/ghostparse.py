#!/usr/bin/env python3
"""Bring GhostParse's website into this one, under ghostparse/ (https://wildye.com/ghostparse/).

GhostParse renders its own pages for us (GET /site-export.json on the GhostParse server, with WEBSITE_URL set to
https://wildye.com/ghostparse), so prices, plans and features always match what the service offers. This writes the
pages and their files, downloads the fonts and images (checking each one's SHA-256), and removes anything an earlier
run wrote that's gone. Links to the dashboard, the API, downloads and the status page stay on ghostparse.com.

    python3 website/tools/ghostparse.py                       # from https://ghostparse.com/site-export.json
    python3 website/tools/ghostparse.py --from export.json    # from a saved copy
    python3 website/tools/build-pages.py                      # then: the sitemap lists the pages

Commit what changed. Run it again whenever GhostParse's website changes (a release, new prices).
"""
import argparse
import hashlib
import json
import pathlib
import re
import sys
import urllib.parse
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "ghostparse"
MANIFEST = ROOT / "tools" / "ghostparse-manifest.json"
# Pages that now have their own WILDYE page: build-pages.py writes a redirect page in their place, so they are skipped here.
MOVED = set(json.loads((ROOT / "tools" / "ghostparse-moved.json").read_text())["moved"])
DEFAULT = "https://ghostparse.com/site-export.json"
EXPECTED_BASE = "https://wildye.com/ghostparse"
SAFE = re.compile(r"^(?:[a-z0-9][a-z0-9._-]*/)*[a-z0-9][a-z0-9._-]*\.(?:html|css|js|json|txt|woff2|png|svg|webp)$")


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"user-agent": "wildye-website-build"})
    with urllib.request.urlopen(req, timeout=60) as res:
        return res.read()


def safe_path(path: str) -> pathlib.Path:
    """Only plain relative paths of the expected kinds, inside ghostparse/: the export comes over the network."""
    if not SAFE.match(path) or ".." in path.split("/"):
        sys.exit(f"Refusing an unexpected path in the export: {path!r}")
    return OUT / path


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--from", dest="source", default=DEFAULT, help="the export's URL, or a saved copy")
    ap.add_argument("--base", default=EXPECTED_BASE, help="the address the pages were rendered for")
    args = ap.parse_args()

    raw = fetch(args.source) if re.match(r"^https?://", args.source) else pathlib.Path(args.source).read_bytes()
    ex = json.loads(raw)
    if ex.get("format") != 1:
        sys.exit(f"Unknown export format {ex.get('format')!r}: update this tool")
    if ex["website_url"].rstrip("/") != args.base.rstrip("/"):
        sys.exit(f"The pages were rendered for {ex['website_url']}, not {args.base}. Set WEBSITE_URL={args.base} on the GhostParse server.")
    app = urllib.parse.urlsplit(ex["app_url"])

    written: set[pathlib.Path] = set()
    changed = 0

    def write(path: str, data: bytes) -> None:
        nonlocal changed
        target = safe_path(path)
        written.add(target)
        if target.exists() and target.read_bytes() == data:
            return
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        changed += 1

    pages = [p for p in ex["pages"] if p["path"] not in MOVED]
    for p in pages:
        write(p["path"], p["html"].encode())
    written.update(OUT / m for m in MOVED)  # the redirect pages build-pages.py writes: kept
    for f in ex["files"]:
        write(f["path"], f["content"].encode())
    for a in ex["assets"]:
        target = safe_path(a["path"])
        if target.exists() and hashlib.sha256(target.read_bytes()).hexdigest() == a["sha256"]:
            written.add(target)
            continue
        url = urllib.parse.urlsplit(a["url"])
        if (url.scheme, url.netloc) != (app.scheme, app.netloc):
            sys.exit(f"Refusing an asset from somewhere else: {a['url']}")
        data = fetch(a["url"])
        if hashlib.sha256(data).hexdigest() != a["sha256"]:
            sys.exit(f"{a['url']} doesn't match its checksum: try again, or check the GhostParse server")
        write(a["path"], data)

    removed = 0
    if OUT.exists():
        for f in sorted(OUT.rglob("*"), reverse=True):
            if f.is_file() and f not in written:
                f.unlink()
                removed += 1
            elif f.is_dir() and not any(f.iterdir()):
                f.rmdir()

    MANIFEST.write_text(json.dumps({
        "generated_at": ex["generated_at"], "source": ex["app_url"],
        "pages": [{"path": p["path"], "title": p["title"]} for p in pages],
    }, indent=2) + "\n")
    print(f"ghostparse/: {len(pages)} pages ({len(ex['pages']) - len(pages)} moved to WILDYE pages), {len(ex['files'])} files, {len(ex['assets'])} assets; {changed} written, {removed} removed")


if __name__ == "__main__":
    main()
