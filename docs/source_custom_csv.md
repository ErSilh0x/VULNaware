# Custom CSV as a Vulnerability Source

Vulnaware can import every scan from custom CSV file on every scanner-import tick.

File is collected from `vulnaware/vuln_scanners/custom_csv/vuln_import/` folder.

The file must already use these canonical, **lowercase** header names. Only `vuln_id` plus one
asset identifier are required; every other column is optional and defaults to empty:

| Column | Required | Example value |
|---|---|---|
| `vuln_id` | **yes** | `CVE-2024-27316` (space/comma/semicolon/newline-separated for several) |
| `ip` | one of these three | `10.20.0.15` |
| `hostname` | one of these three | `web01` |
| `fqdn` | one of these three | `web01.corp.local` |
| `os` | no | `Ubuntu 24.04` |
| `vulnerable_component` | no | `nginx 1.24.0` |
| `severity` | no | `high` |
| `cvss3` | no | `7.5` (dot **or** comma decimal) |
| `cvss2` | no | `6.8` |
| `patch` | no | `nginx-1.26.2` |
| `how_to_fix` | no | `Upgrade nginx to 1.26.2` |
| `description` | no | `HTTP/2 CONTINUATION flood` |
| `trend` | no | `true` / `false` — parsed, but **never scored** (see below) |
| `status` | no | `new` |

```csv
ip;hostname;fqdn;os;vulnerable_component;severity;patch;how_to_fix;description;vuln_id;cvss3;cvss2;trend;status
10.20.0.15;web01;web01.corp.local;Ubuntu 24.04;nginx 1.24.0;high;nginx-1.26.2;Upgrade nginx to 1.26.2;HTTP/2 CONTINUATION flood;CVE-2024-27316;7.5;;false;new
192.0.2.40;db01;;;OpenSSH 8.9p1;critical;;;;CVE-2024-6387 CVE-2024-3094;9.8;;;new
```

Minimal valid file:

```csv
vuln_id;ip;severity;cvss3
CVE-2024-3094;10.20.0.15;critical;10.0
```

Four differences from the MaxPatrol format worth noting:

- Column names are lowercase `cvss3` / `cvss2`, not `CVSS3` / `CVSS2`, and there is no
  `DiscovertTime` column — first-seen time is recorded at import.
- Missing columns are fine here; MaxPatrol's importer requires all 15.
- A `trend` value is read but earns **no** trending bonus. That bonus represents the Positive
  Technologies trending signal specifically, so the scoring engine only honours it on rows
  whose source is the MaxPatrol importer.
- A row with no CVE is **dropped**, BDU id or not. The BDU bucket is MaxPatrol-only for the
  same reason `trend` is: a `BDU:` id in an arbitrary CSV is not a PT-resolved identifier, and
  once stored nothing downstream could tell the two apart.