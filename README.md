# Defender XDR DefectDojo Sync (dxdds)

Synchronises Defender XDR / Defender for Endpoint software-vulnerability
occurrences into DefectDojo, keeping the vulnerability lifecycle in sync.

See `SPEC.md` for the normative contract. This is the reference implementation.

## Build

```
cargo build --release
```

## Configure

Connection and runtime configuration use environment variables (or a `.env` file
in the working directory). SLA policies use `SLA.config.yml` (see below).
See `SPEC.md` §9.1 for the environment table. Required:

```
DEFENDER_TENANT_ID
DEFENDER_CLIENT_ID
DEFENDER_CLIENT_SECRET            # or DEFENDER_CLIENT_SECRET_FILE
DD_URL                           # e.g. https://dojo.example
DD_API_TOKEN                     # or DD_API_TOKEN_FILE
```

DefectDojo list requests use `DD_PAGE_SIZE` (default `1000`, range
`1..=10000`). Startup fetches the deployed `/api/v2/oa3/schema/` and fails
before syncing if mandatory filters or request fields are missing. Legacy Endpoint
support is optional and selected from the schema before provisioning; unsupported
Endpoint APIs do not block the core sync. Development environments are listed
without a `name` filter and matched client-side across all pages.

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

## Device onboarding filter

Set `SYNC_ALLOWED_ONBOARDING_STATUSES=Onboarded,CanBeOnboarded` in `.env` to
sync only devices with these onboarding statuses. Matching is exact,
case-insensitive, and ignores surrounding whitespace. Use the API values, not UI
labels. Empty or unset disables this filter, including for missing/unknown statuses.
Existing health-status and Defender exclusion checks still apply.

When enabled, missing or unlisted onboarding statuses skip asset provisioning
and baseline/delta findings processing, including previously mapped devices.
Skipped devices are counted in the Assets `skipped` summary and logged at debug.
Their existing Products, findings, and local mappings are left untouched; they
are not marked inactive solely because of this filter. A device with an allowed
status resumes syncing its existing mapping. Restart after configuration changes.
Devices absent from a complete inventory retain the existing inactivity policy.

## Asset metadata synchronization

The Assets phase synchronizes metadata from every eligible Defender machine to
its DefectDojo Product, both when the Product is created and on later runs.

### Device activity (not Product business lifecycle)

Product `active` and `lifecycle` are **never written**. Inactivity, exclusion, or
communication problems do not automatically retire a Product.

* Eligible machines have `Defender inventory status: Active` in their managed
  Product description and no local `deactivated_at` timestamp.
* Only after a complete successful inventory, mapped machines outside the active
  set receive `Defender inventory status: Inactive (outside active inventory)`;
  their remaining last-known description metadata is retained and SQLite records
  the deactivation time.
* Returning machines reuse their Product/Engagement/Test and clear the local
  timestamp. Existing inactive mappings are reconciled too, without resetting
  their original timestamp. Unchanged descriptions are not PATCHed.
* The status line is replaced rather than appended repeatedly; descriptions are
  UTF-8 safely capped at 4000 bytes with status and ownership ahead of other
  metadata. A failed status PATCH does not commit a local status transition.

Findings remain governed by vulnerability events. Asset summary
`deactivated`/`reactivated` counts refer to **local inventory-status transitions**,
not Product retirement or lifecycle changes. Existing SQLite files require no
new migration for this policy.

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
| - | `Very Low` |
| `Low` | `Low` |
| `Normal` | `Medium` |
| `High` | `High` |
| - | `Very High` |

The mapped value is set when the Product is created and updated when
`deviceValue` changes. Missing or unknown values leave the existing DefectDojo
criticality unchanged. Values are matched case-insensitively with surrounding
whitespace ignored.

> **Important:** this mapping deliberately uses `deviceValue` from
> `/api/machines`, not Defender XDR's separate **Criticality** value.
> Criticality is not present in `/api/machines`; it is available only through
> Exposure Graphs (Advanced Hunting query needed).

### Automatic SLA synchronization

`SLA_CONFIG_PATH` defaults to `SLA.config.yml` in the working directory. The file
is required and read once at startup; restart dxdds after changing it.
`sla_configurations`, `device_value_mappings`, and optional `tag_mappings` are
**top-level siblings**, as in the supplied file.

* Before any API access, validate YAML syntax, duplicate keys, required/unknown
  fields, unique nonempty SLA names, boolean enforcement/reactivation flags and
  integer `sla_days` in `0..=2147483647`. Both top-level collections must be
  nonempty. Each mapping must reference a name declared in `sla_configurations`.
* Before syncing devices or vulnerabilities, resolve SLAs by exact,
  case-sensitive name across all API pages. Create missing names only. Existing
  SLA definitions are **never edited**, even when configured days or flags differ.
  Ambiguous remote names or failed creation abort startup.
* Each assets phase assigns the mapped `sla_configuration` to new and previously
  synced Products, including inactive and excluded devices already in local state.
  Existing Product assignments are PATCHed only when different. New/recovered
  Products receive their SLA before engagement/test provisioning and findings sync.
* Optional `tag_mappings` selects SLAs using effective Product tags: existing
  manual/retained tags plus newly synchronized Defender tags. The first matching
  rule wins and overrides Device Value. Matching is exact and case-sensitive;
  configuration tag whitespace is trimmed. Use normalized Product tag spelling
  (`Corporate_servers`, not `Corporate servers`). Empty/absent rules or no match
  fall back to Device Value. Duplicate/empty tags, unknown rule fields, and
  undeclared SLA references fail startup. This applies to new, recovered, active,
  and inactive mapped Products, subject to the onboarding filter. Tags and SLA
  changes are combined into one PATCH; recovered Products are read to include
  their manual tags. Since Defender tags are additive, removed source tags can
  continue selecting an SLA until removed from the Product.

  ```yaml
  tag_mappings:
    - tag: "production"
      sla: "Critical Asset"
    - tag: "development"
      sla: "Non-Critical Asset"
  ```

* Mapping keys support `very low`, `low`, `medium`, `high`, and `very high`;
  `normal` is an alias for `medium`. Case and surrounding whitespace are ignored;
  duplicate normalized keys are rejected.
* When no tag rule matches, current Defender `deviceValue` takes precedence. Offboarded devices missing
  from Defender use their Product's last synced `business_criticality`. Older
  Products without known criticality, or devices with unknown/unmapped values,
  retain their existing SLA. No value is guessed and no unrelated Product is updated.
* Startup requires the SLA list/create API and Product `sla_configuration` PATCH
  field in the deployed OpenAPI schema. No SQLite reset or baseline rerun is needed.

API references: [SLA fields](https://defectdojo-api-generated.readthedocs.io/en/latest/apimodels/SLAConfiguration/),
[SLA endpoints](https://defectdojo-api-generated.readthedocs.io/en/latest/apimodels/SlaConfigurationsApi/),
[Product SLA association](https://defectdojo-api-generated.readthedocs.io/en/latest/apimodels/Product/).

## Exploitability mapping

Defender `exploitabilityLevel` determines the Finding exploit flags (case-insensitive,
with surrounding whitespace ignored):

| Defender value | Known Exploited | Verified |
| --- | --- | --- |
| `NoExploit` | No | No |
| `ExploitIsPublic` | Yes | No |
| `ExploitIsVerified` | Yes | Yes |
| `ExploitIsInKit` | Yes | No |

Missing/unknown levels set both flags false; unknown levels log a safe warning.
`isExploitAvailable` remains in descriptions but does not override these flags.
Manual-exception refreshes leave both flags untouched; mitigation clears Verified.
Existing findings receive the new mapping when processed by baseline or delta;
there is no automatic backfill of unchanged findings.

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
  - `system=defender page=N rows_this_page=… "fetched page"` per Defender OData page.

  The occurrence `key` is already a SHA-256 hash (`defender-xdr:v1:sha256:…`),
  the machine id and source event id are logged only as `hash12`. No raw
  Defender rows, tokens, or hostnames are emitted at any level (§10.3).

## State

A SQLite database (`STATE_DB_PATH`, default `./defender_dojo_sync.sqlite`)
holds the delta cursor, machine→Product mappings, occurrence→Finding mappings,
and event watermarks. An exclusive file lock (`*.lock`) enforces single
instance. Versioned transactional migrations run on startup. A database with a
schema version newer than this binary supports is rejected before migrations
or journal-mode changes; use a compatible newer binary rather than downgrading
against that database. Run history records the persisted cursor at run start
and finish, including failed runs and incomplete bootstrap attempts.

Vulnerability exports are no longer retained as one in-memory collection:

* Baseline pages are reconciled individually. A later page failure leaves
  bootstrap incomplete; successful remote writes are reconciled on retry.
* Delta pages are normalized and staged in SQLite before any Finding writes.
  Ordered batches preserve fractional event timestamps and keep same-time RBAC
  groups together, including pairs split across API pages. Staged watermarks and
  the cursor commit atomically after all devices succeed. Valid deliberately
  skipped events contribute to cursor progress; malformed events do not.
* Migration **3** adds staging tables without resetting mappings or the cursor.
  Staging contains vulnerability evidence, so protect the state directory and
  allow disk space for a complete delta export. Successful/failed phases clear
  staging; interrupted-process staging is cleared on the next startup.
* JSON responses are capped at **128 MiB** before parsing; reduce the API page
  size if this limit is reached. Delta batches target **256 rows**, expanding to
  finish a timestamp group, with hard limits of **4096 rows / 64 MiB**. Oversized
  batches fail safely without committing cursor progress, rather than exhausting
  memory. These limits bound export buffers, not the entire process or per-Test
  Finding caches.

## What is unit-tested

Pure logic + state store: identity hashing, host sanitisation (UTF-8-safe),
the lifecycle state machine (DECIDE), RBAC-move grouping, cursor math,
staleness, health-status eligibility, exploit verification, pagination-link
validation, retry classification, config validation, SQLite migrations and
atomic watermark commits (`cargo test`).

Compatibility regression tests use the reduced captured schema at
`tests/fixtures/defectdojo-3.1.101.json`, plus synthetic SLA and legacy variants
(the reduced capture omits SLA contracts). They cover mandatory versus optional
contracts, stale Endpoint IDs, paginated environment/SLA lookup, create-only SLA
resolution, current/historical device assignments, inactivity/return, description
idempotency, and failure paths. SLA writes have been tested with mock HTTP only.
Schema compatibility was checked against the deployed API version **3.1.101**;
this is not a claim of live write testing or support for every release.

Behavioural acceptance tests that require live Defender/DefectDojo
connectivity (§11 items 37–43, 48, 53, 58 network paths) are exercised by the
production client against the configured instances; capture contract payloads
per `SPEC.md` §12 and §3.2 against `{DD_URL}/api/v2/oa3/schema/` before
release.

## Notes / spec conformance

* **Optional legacy Endpoints; Locations deferred.** Startup enables legacy
  Endpoint integration only when the schema advertises the required Endpoint
  GET filters, POST/PATCH fields, and `endpoints` on **both** Finding POST and
  PATCH. Read-only compatibility routes or missing association fields select
  no-Endpoint mode and emit a warning. No Endpoint is created/renamed, and
  `endpoints` is omitted from Finding payloads—even if SQLite still contains
  old Endpoint IDs. Those IDs are retained but unused in this mode. A 403 after
  advertised support remains an error, not feature detection.
  Findings are still tracked per machine via Product/Engagement/Test and
  `unique_id_from_tool`; hostname metadata stays in descriptions. Full V3
  Locations wiring is deferred. URL IDs and Location IDs must not be assumed
  interchangeable; verify association behaviour before adding it.

* `pageSize` (never `$top`) for vulnerability exports; `$top` only for
  `/api/machines` with max 10000.
* OAuth client-credentials token cached until `expires_in - 60s`; one forced
  refresh on a 401, repeated 401 fails the run as auth.
* Defender `@odata.nextLink` and DefectDojo DRF `next` are origin-validated;
  credentials are never forwarded cross-origin. Automatic HTTP redirects are
  disabled, and transport errors omit request URLs.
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
  the sync names its product `"{hostname} #{machine_hash12}"`, truncating the
  hostname to keep the suffix within the 255-byte name limit. This fallback
  applies to creation and rename, including collisions in other Product Types.
  Clean instances keep the plain hostname.
* Manual exceptions (`false_p`/`out_of_scope`/`risk_accepted`) are never
  reopened and their flags never cleared.
* Secrets use `secrecy::SecretString`; Config `Debug` redacts them; nothing
  sensitive is logged (no tokens, raw rows, `diskPaths`, `registryPaths`).
