# Defender XDR DefectDojo Sync (dxdds)

Synchronises Defender XDR / Defender for Endpoint software-vulnerability
occurrences into DefectDojo, keeping the vulnerability lifecycle in sync.

See `SPEC.md` for the normative contract. This is the reference implementation.

## Build

```
cargo build --release
```

## Configure

All configuration is via environment variables (or a `.env` file in the working
directory). See `SPEC.md` §9.1 for the full table. Required:

```
DEFENDER_TENANT_ID
DEFENDER_CLIENT_ID
DEFENDER_CLIENT_SECRET            # or DEFENDER_CLIENT_SECRET_FILE
DD_URL                           # e.g. https://dojo.example
DD_API_TOKEN                     # or DD_API_TOKEN_FILE
```

DefectDojo list requests use `DD_PAGE_SIZE` (default `1000`, range
`1..=10000`). Startup fetches the deployed `/api/v2/oa3/schema/` and fails
before syncing if required filters or request fields are missing.

Run once:

```
SYNC_INTERVAL_SECONDS=0 cargo run --release
```

Run as a long loop (default hourly):

```
cargo run --release
```

## Run modes

* `SYNC_INTERVAL_SECONDS=0` — one-shot: exit `0` success, `1` run failure,
  `2` startup/configuration/lock failure.
* `SYNC_INTERVAL_SECONDS>0` — loop. SIGINT/SIGTERM stop after the current
  operation and exit `0`.

## Asset metadata synchronization

The Assets phase synchronizes metadata from every eligible Defender machine to
its DefectDojo Product, both when the Product is created and on later runs.

### Tags

Defender `/api/machines` `machineTags` are synchronized additively:

* missing Defender tags are added to the Product;
* existing DefectDojo tags are preserved;
* spaces are replaced with underscores because DefectDojo tags cannot contain
  spaces (for example, `Corporate servers` becomes `Corporate_servers`);
* duplicate normalized tags are ignored; and
* tags removed from Defender are not removed from DefectDojo.

### Criticality

Product `business_criticality` is synchronized from Defender XDR's
`deviceValue` field returned by `/api/machines`:

| Defender `/api/machines` `deviceValue` | DefectDojo criticality |
| --- | --- |
| `Low` | `Low` |
| `Normal` | `Medium` |
| `High` | `High` |

The mapped value is set when the Product is created and updated when
`deviceValue` changes. Missing or unknown values leave the existing DefectDojo
criticality unchanged; DefectDojo's `Very Low` value is never selected.

> **Important:** this mapping deliberately uses `deviceValue` from
> `/api/machines`, not Defender XDR's separate **Criticality** value.
> Criticality is not present in `/api/machines`; it is available only through
> Exposure Graphs (Advanced Hunting query needed).

## Deviation: mitigated timestamp is server-managed

DefectDojo community editions reject editing the Finding `mitigated` timestamp
(`EDITABLE_MITIGATED_DATA=false`, HTTP 400); the field is editable only on
DefectDojo Pro. The sync therefore never sends `mitigated` in Finding PATCHes —
`is_mitigated` is set and the server records its own mitigation time.

## Logs

Logs go to **stderr** only (`tracing`): pretty when a TTY is attached,
JSON otherwise — redirect for a file (`2>> sync.log`) or capture via the
systemd journal. Verbosity is `LOG_LEVEL` (`error`/`warn`/`info`/`debug`/
`trace`, default `info`).

* `info` (default): one line per run start + one structured **phase summary**
  line per phase (`run summary: phase=… outcome=… created=… …`). This is
  where you see the totals.
* `debug`: adds **per-item** progress lines, all sanitised per §10.1 —
  - `phase=assets machine=<hash12> … "machine synced"` per machine,
  - `phase=baseline occurrence=<occurrence-key> action=… processed=N "baseline row applied"` per vulnerability row,
  - `phase=delta occurrence=<occurrence-key> status=… event_id_hash=<hash12> outcome=… "delta event applied"` per delta event,
  - `system=defender page=N rows_this_page=… total_rows=… "fetched page"` per Defender OData page.

  The occurrence `key` is already a SHA-256 hash (`defender-xdr:v1:sha256:…`),
  the machine id and source event id are logged only as `hash12`. No raw
  Defender rows, tokens, or hostnames are emitted at any level (§10.3).

## State

A SQLite database (`STATE_DB_PATH`, default `./defender_dojo_sync.sqlite`)
holds the delta cursor, machine→Product mappings, occurrence→Finding mappings,
and event watermarks. An exclusive file lock (`*.lock`) enforces single
instance. Versioned transactional migrations run on startup.

## What is unit-tested

Pure logic + state store: identity hashing, host sanitisation (UTF-8-safe),
the lifecycle state machine (DECIDE), RBAC-move grouping, cursor math,
staleness, health-status eligibility, exploit verification, pagination-link
validation, retry classification, config validation, SQLite migrations and
atomic watermark commits (`cargo test`, 34 tests).

Behavioural acceptance tests that require live Defender/DefectDojo
connectivity (§11 items 37–43, 48, 53, 58 network paths) are exercised by the
production client against the configured instances; capture contract payloads
per `SPEC.md` §12 and §3.2 against `{DD_URL}/api/v2/oa3/schema/` before
release.

## Notes / spec conformance

* **DefectDojo V3_FEATURE_LOCATIONS.** When the target DefectDojo has the
  Locations feature enabled, legacy `POST /api/v2/endpoints/` is deprecated
  (HTTP 403). The sync auto-detects this once per process and degrades the
  Endpoint association to a no-op: no Endpoint is created/renamed, and the
  `endpoints` field is omitted from Finding payloads. Findings are still
  tracked per machine via the Product/Engagement/Test hierarchy and their
  `unique_id_from_tool`; the machine hostname is preserved in the Product and
  Finding descriptions. Full V3 Locations wiring (`url` + `location_products`
  + `location_findings`) is not implemented because the deployed OpenAPI
  schema does not expose the Location id from the URL response; implement it
  against your Pro instance's schema per SPEC.md §3.2 if you need the
  Finding↔Location link.

* `pageSize` (never `$top`) for vulnerability exports; `$top` only for
  `/api/machines` with max 10000.
* OAuth client-credentials token cached until `expires_in - 60s`; one forced
  refresh on a 401, repeated 401 fails the run as auth.
* Defender `@odata.nextLink` and DefectDojo DRF `next` are origin-validated;
  credentials are never forwarded cross-origin (reqwest also strips
  auth headers across redirect hosts).
* Finding lookup scoped by `test + unique_id_from_tool`; 0 create, 1 update,
  >1 abort. POST-after-timeout reconciles via natural key before any retry.
* **Device identity is always `deviceId`.** Hostname is display metadata and
  never substitutes for an unknown machine mapping. Real exports routinely
  contain rows for `Inactive`/offboarded devices; one such row must not block
  the entire import. A device in the current inventory but not eligible (§7.3)
  is skipped as `device not in active set`; any other unmapped `deviceId` is
  skipped as `unresolved device reference`. Skips are counted per row (`debug`),
  surface as `skipped=N` in the phase summary, and raise a `warn` when non-zero.
  Machine-id lookups are case-insensitive (Defender GUID casing hardening).
* **Server-side filters are best-effort (§3.2).** DefectDojo (django-filter)
  silently ignores query params it does not recognise. All identity lookups
  therefore re-scope client-side: Products/Environments/Test Types by `name`,
  Findings by `(test, unique_id_from_tool)`. Without the Finding guard, every
  occurrence after the first in a test would adopt that test's first Finding
  (one finding per machine — most vulnerabilities never imported).
* **Globally-unique product names.** DefectDojo enforces the Product `name`
  as globally unique (shown by `POST products/` 400 "product with this name
  already exists"). Product identity is the machine-id mapping, never the
  name (§7.1), and an unrelated same-named product is never adopted (§3.6 /
  oracle 33). When the bare hostname is already taken by a non-owned product,
  the sync names its product `"{hostname} #{machine_hash12}"` so it never
  collides. Clean instances keep the plain hostname.
* Manual exceptions (`false_p`/`out_of_scope`/`risk_accepted`) are never
  reopened and their flags never cleared.
* Secrets use `secrecy::SecretString`; Config `Debug` redacts them; nothing
  sensitive is logged (no tokens, raw rows, `diskPaths`, `registryPaths`).
