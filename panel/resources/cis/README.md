# CIS benchmark content

`ssg-ubuntu2404-ds.xml.xz` is the Ubuntu 24.04 SCAP data stream from
[ComplianceAsCode](https://github.com/ComplianceAsCode/content) release
**v0.1.83**, compressed with `xz -9`. `mh security cis-scan` runs its profile
`xccdf_org.ssgproject.content_profile_cis_level1_server` (CIS Ubuntu Linux
24.04 LTS Benchmark v1.0.0, Level 1 – Server) with `oscap xccdf eval`, read-only.

Ubuntu's own `ssg-debderived` package (0.1.71 on 24.04) has no Ubuntu content,
and 0.1.83's 26.04 data stream has no CIS profile yet, so the 24.04 content is
bundled here and used on 26.04 servers too (see `CisScan::content()`).

| File | SHA-256 |
|---|---|
| `scap-security-guide-0.1.83.zip` (SHA-512 as published with the release) | `3e21457e…8739c5b1` |
| `ssg-ubuntu2404-ds.xml` (unpacked) | `a194696d464e7a8c3249e1e16c27245a2a5b91a8922e1190c787aed59cfff346` |
| `ssg-ubuntu2404-ds.xml.xz` | `b6e6f76375a661589526b935a081e4e4915c5c1b38ebdaa0fe635eda7196d7d6` |

`CisScan::CONTENT_SHA256` holds the unpacked hash; a server refuses to scan
with content that doesn't match it.

To update: download the new release zip and its `.sha512`, check it, take
`ssg-ubuntu2404-ds.xml`, `xz -9` it here, and update `CONTENT_SHA256`,
`CONTENT_VERSION` and this table. Licence: BSD-3-Clause (`LICENSE`).
