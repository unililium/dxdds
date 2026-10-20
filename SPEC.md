# Defender XDR → DefectDojo Sync — Implementation Specification

**Version:** 2.1  
**Target implementation:** Rust  
**Status:** Normative implementation specification  

This document defines the complete contract for a synchronisation service that imports **devices (machines)** and **software vulnerability occurrences** from Microsoft Defender XDR / Microsoft Defender for Endpoint into DefectDojo and keeps the vulnerability lifecycle synchronised automatically.

It is intended to be sufficient for implementing the service from scratch in Rust. Unless a section is explicitly labelled informative, statements using **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** are normative.

The service MUST:

- import one DefectDojo Product per Defender machine;
- import one DefectDojo Finding per affected machine × software occurrence × CVE;
- synchronise New, Updated, Fixed, and re-detected lifecycle transitions;
- preserve human triage and exception decisions made in DefectDojo;
- tolerate retries, duplicate pages, overlapping cursors, and process crashes;
- avoid leaking Defender host evidence, OAuth credentials, or DefectDojo tokens;
- run either once or as a long-running loop.

## Contents

1. Goal and architecture
2. External system contracts: Defender
3. External system contracts: DefectDojo
4. Data mapping and identity rules
5. Vulnerability lifecycle state machine
6. Cursor, baseline, and idempotency semantics
7. Device synchronisation semantics
8. Failure, consistency, and reliability semantics
9. Configuration
10. Logging, metrics, and security
11. Acceptance tests
12. Appendix: payloads, state schema, and implementation guidance

---

# 1. Goal and architecture

## 1.1 Goal

The synchroniser MUST:

- import eligible Defender machines as DefectDojo Products;
- associate one Engagement and one Test with each mapped Product, plus an Endpoint only when the deployed schema supports the complete legacy Endpoint contract (§3.2);
- import each unique vulnerability occurrence as a Finding;
- refresh Finding metadata when Defender reports an update;
- mitigate a Finding when Defender reports it fixed;
- reopen an ordinary mitigated Finding when Defender reports it again;
- never automatically override `false_p`, `out_of_scope`, or `risk_accepted` decisions;
- preserve sufficient local state to make repeated runs deterministic and idempotent.

## 1.2 Unit of vulnerability identity

The source export is occurrence-oriented. A logical occurrence is identified by:

```text
machine ID + software vendor + software name + software version + CVE
```

Consequently, two packages or versions affected by the same CVE on the same machine MUST remain distinct Findings. Closing one software occurrence MUST NOT close another active occurrence.

A future aggregation mode that produces one machine × CVE Finding MAY be added, but it is outside this specification unless it tracks all underlying occurrences and closes the aggregate only when none remain active.

## 1.3 Phases per run

A run consists of the following phases:

1. **Assets** — retrieve a complete machine inventory and synchronise eligible machines.
2. **Baseline** — on bootstrap only, import the current full vulnerability snapshot.
3. **Delta** — retrieve and apply changes since the persisted cursor.
4. **Finalise** — atomically persist phase state and emit summaries.

The Assets phase MUST complete before Baseline or Delta so that every vulnerability row can resolve its machine, Test, and optional Endpoint.

## 1.4 Bootstrap sequence

When no delta cursor exists and baseline import is enabled, the service MUST:

1. acquire the process lock;
2. record `bootstrap_started_at` in UTC before fetching the baseline;
3. complete Assets;
4. complete Baseline;
5. persist the initial delta cursor as `bootstrap_started_at - overlap`;
6. immediately run Delta from that cursor, or finish successfully and use it on the next scheduled run.

The service MUST NOT apply the preceding 14 days of historical delta events over a newly imported current baseline. Doing so could regress the current snapshot with an older Fixed or New event.

If baseline import is disabled and no cursor exists, Delta starts at `now - configured_max_lookback`, subject to Defender's maximum supported lookback.

## 1.5 State store

A local SQLite database persists at least:

- schema version;
- delta cursor;
- successful poll time;
- machine → DefectDojo mappings;
- vulnerability occurrence → Finding mappings;
- last applied source event timestamp, event ID, and status;
- run metadata and phase status;
- inventory snapshot markers.

The database is authoritative for synchroniser bookkeeping but is not authoritative for Defender or DefectDojo data. It MAY be deleted and rebuilt using Assets plus Baseline, at the cost of re-resolving remote objects.

Database migrations MUST be versioned and transactional.

## 1.6 Time conventions

- All internal timestamps MUST be timezone-aware UTC values.
- All persisted timestamps MUST use RFC 3339 UTC form.
- Source timestamps without an offset that are documented or empirically known to be UTC MUST be parsed as UTC.
- System local time MUST NOT influence cursor comparison or mitigation time.
- A single run-scoped clock value SHOULD be captured for deterministic defaults and summaries.

---

# 2. External system contracts: Defender

## 2.1 Authentication

Use OAuth 2.0 client credentials against Microsoft Entra ID:

```http
POST https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&
client_id=...&
client_secret=...&
scope=https%3A%2F%2Fapi.securitycenter.windows.com%2F.default
```

The implementation MUST:

- cache a token until `expires_in - 60 seconds`;
- prevent concurrent requests from causing a token-refresh stampede;
- on the first 401 for a request, invalidate the cached token, obtain a new token, and retry that request exactly once;
- treat a repeated 401 as a non-retryable authentication failure for that run;
- never log the token, client secret, form body, or complete authentication response.

Required application permissions are:

- `Machine.Read.All` for machine inventory;
- `Vulnerability.Read.All` for vulnerability exports.

Admin consent MUST be granted to the service principal for the resource audience represented by the requested scope. A token with the wrong audience or absent application roles MUST be reported as a configuration/authentication failure; repeated authentication alone will not correct the permission assignment.

Default API host and token scope:

| Setting | Value |
|---|---|
| Defender API host | `https://api-eu.security.microsoft.com` |
| OAuth scope | `https://api.securitycenter.windows.com/.default` |

Regional Defender API hosts MAY be configured. Host and scope compatibility MUST be validated by a startup connectivity check or clearly diagnosed on the first request.

## 2.2 Endpoints

| Endpoint | Purpose | Initial page parameter |
|---|---|---|
| `GET /api/machines` | Machine inventory | `$top`, maximum 10,000 |
| `GET /api/machines/SoftwareVulnerabilitiesByMachine` | Current full baseline | `pageSize` |
| `GET /api/machines/SoftwareVulnerabilityChangesByMachine?sinceTime=<ts>` | Incremental changes | `pageSize` |

### Critical pagination rule

The vulnerability export endpoints MUST use `pageSize`; they MUST NOT use `$top` to request a complete export. `$top` limits returned records and may prevent an `@odata.nextLink` from being returned.

For the initial request:

```text
/api/machines?$top={machine_page_size}&$filter=isExcluded eq false
/api/machines/SoftwareVulnerabilitiesByMachine?pageSize={vulnerability_page_size}
/api/machines/SoftwareVulnerabilityChangesByMachine?sinceTime={cursor}&pageSize={vulnerability_page_size}
```

Machines are fetched with `$filter=isExcluded eq false` (OData); clients MUST additionally skip
any machine whose `isExcluded` is true even if a tenant ignores the filter. Excluded machines are
not part of the active inventory: the §7.4 sweep marks their existing mappings and managed
Product descriptions inactive. Their existing identities are reused on reappearance; Products
are not retired, deleted, or re-created.

For subsequent pages, follow `@odata.nextLink` without reconstructing its query or re-appending `pageSize`, `$top`, `sinceTime`, or skip-token parameters.

## 2.3 Pagination safety

Before following a Defender `@odata.nextLink`, the service MUST:

- parse it as an absolute HTTPS URL;
- reject embedded user information;
- require the origin to match `DEFENDER_API_URL` or an explicit configured allow-list;
- preserve the returned path and query exactly;
- refuse to forward the bearer token to a different origin;
- detect repeated URLs and abort a pagination loop;
- cap pages at `SYNC_MAX_PAGES`, default 10,000.

Reaching the page cap, observing a repeated next link, or receiving a malformed next link MUST abort the phase. A partial export MUST never be considered complete.

## 2.4 Limits and retry hints

- `/api/machines` page size MUST be in `1..=10000`.
- Vulnerability export `pageSize` MUST be positive and MUST NOT exceed 200,000.
- The delta endpoint requires `sinceTime`.
- Delta lookback MUST NOT exceed 14 days.
- The implementation MUST honour `Retry-After` when present.
- Client-side request pacing SHOULD avoid exceeding Defender service limits.

A conservative default vulnerability page size of 25,000 is RECOMMENDED to limit memory and response size; 200,000 remains configurable.

## 2.5 Timestamp and row quirks

The implementation MUST support:

- delta `eventTimestamp`, for example `2026-07-10T03:30:05.445216Z`;
- source timestamps with variable fractional precision;
- baseline `firstSeenTimestamp` and `lastSeenTimestamp` in space-separated UTC form, for example `2026-06-16 00:35:10`;
- nullable optional fields;
- additional undocumented fields without deserialisation failure.

Baseline rows contain no lifecycle `status` and no `eventTimestamp`.

Delta rows contain:

- `status`: `New`, `Updated`, or `Fixed`;
- `eventTimestamp`;
- `id`, representing a source event/record identifier.

Raw vulnerability rows may contain sensitive `diskPaths`, `registryPaths`, and host details. They MUST NOT be logged or included in error messages.

## 2.6 RBAC-group movement

A device moving between Defender RBAC groups may generate paired events for the same occurrence and source time, including a `Fixed` record in the former group and a `New` record in the new group.

Before lifecycle application, the service MUST normalise and group events by:

```text
occurrence identity + eventTimestamp
```

If the same occurrence and timestamp contains `Fixed` and `New` records that differ only by RBAC group, treat the group as an RBAC move:

- retain the occurrence as active;
- apply the New representation;
- update stored RBAC metadata;
- count the pair as one resolved source transition;
- do not temporarily mitigate the Finding.

`rbacGroupId` MUST NOT form part of the durable Finding identity.

## 2.7 Defender DTO tolerance

Deserialisation SHOULD distinguish:

- required identity/lifecycle fields, whose absence is an error in the relevant phase;
- optional descriptive fields, whose absence does not abort a run;
- unknown fields, which are ignored.

The implementation MUST NOT deserialize secrets or raw evidence into structures whose automatic debug representation can reach logs.

---

# 3. External system contracts: DefectDojo

## 3.1 Authentication and transport

Use DefectDojo API v2:

```http
Authorization: Token <api_key>
Accept: application/json
Content-Type: application/json
```

Non-loopback plain HTTP MUST be rejected by default. It MAY be enabled only by an explicit `DD_ALLOW_INSECURE_HTTP=true` override, which MUST emit a prominent warning on every run.

The implementation SHOULD support a custom CA bundle and MUST verify TLS certificates by default.

## 3.2 Version and schema compatibility

DefectDojo API serializers can vary by release. The target DefectDojo version and its generated OpenAPI schema are authoritative.

The implementation MUST:

- declare the minimum and tested DefectDojo version range in release documentation;
- run contract tests against the production-target version;
- validate payload assumptions against `/api/v2/oa3/schema/` during development/CI;
- fail clearly when a required field or endpoint is incompatible.

Fields described below are normative for this project, but their JSON representation MUST follow the target instance's OpenAPI schema. In particular, verify `vulnerability_ids`, `found_by`, and `numerical_severity`.

Startup MUST validate mandatory contracts and select optional legacy Endpoint support before
provisioning or cloning clients for parallel work. Enable Endpoint integration only when:

- Endpoint GET advertises `host` and `product` filters;
- Endpoint POST accepts `host` and `product`;
- Endpoint PATCH accepts `host`;
- Finding POST and PATCH each accept `endpoints` (checked independently).

If any of these optional capabilities is absent, warn once at startup and use no-Endpoint
mode: no Endpoint creation or rename requests, and no `endpoints` field in any Finding
payload, even when SQLite contains an old Endpoint ID. Retain those IDs in state without
using them in this mode. A 403 when support was advertised MUST remain a permission/API
error; it MUST NOT be interpreted as feature detection. Full Locations integration is deferred.

Product `active` is not part of the required contract; Product `active` and `lifecycle` are
never written (§7.6). Development-environment lookup MUST omit the unsupported `name`
query parameter, consume all pages, and match the name client-side.

The reduced captured fixture `tests/fixtures/defectdojo-3.1.101.json` covers the deployed
API schema version 3.1.101. It preserves the relevant request-schema references and
POST/PATCH differences rather than generating them from client expectations. Synthetic
legacy variants test capability selection; this does not claim live write compatibility
with every DefectDojo release.

## 3.3 Endpoints

The service uses:

```text
/api/v2/product_types/
/api/v2/products/
/api/v2/engagements/
/api/v2/tests/
/api/v2/test_types/
/api/v2/development_environments/
/api/v2/endpoints/
/api/v2/findings/
```

`/api/v2/endpoints/` is used only in legacy Endpoint mode (§3.2).
Paths MUST retain trailing slashes. A response with HTML when JSON was expected MUST be treated as a protocol/configuration error and MUST NOT be deserialised as JSON.

## 3.4 DRF pagination safety

List responses use:

```json
{
  "count": 123,
  "next": "https://dojo.example/api/v2/findings/?limit=100&offset=100",
  "previous": null,
  "results": []
}
```

Before following `next`, apply the same origin-validation rules as §2.3. The DefectDojo token MUST never be forwarded to another origin.

All natural-key lookups MUST consume every returned page unless the query contract guarantees uniqueness and the client has already detected more than one match.

## 3.5 Natural-key resolution

Lookup-then-create is not an atomic server-side upsert. The synchroniser MUST make it safe through scoped resolution and reconciliation.

### Finding lookup

Scope Finding lookup by:

```text
test_id + unique_id_from_tool
```

Result handling:

| Matches | Behaviour |
|---:|---|
| 0 | Create the Finding |
| 1 | Store/use the Finding ID |
| >1 | Abort as ambiguous; never select the first |

After a POST timeout, connection loss, or ambiguous retryable response, the client MUST re-resolve the natural key before attempting another POST. This handles the case where DefectDojo committed the object but the client did not receive the response.

The same pattern applies to Product Type, Product, Engagement, Test, Test Type, Environment, and Endpoint creation using their defined scoped natural keys.

## 3.6 Object model per machine

The recommended and normative hierarchy is:

```text
Product Type: configured DD_PRODUCT_TYPE_NAME (default "Defender XDR")
  Product: one per Defender machine
    Engagement: configured shared name, scoped to Product
      Test: configured shared name/type, scoped to Engagement
        Findings: vulnerability occurrences for that machine
    Endpoint: sanitised hostname (only in legacy Endpoint mode)
```

`osPlatform` is metadata, not the Product Type. This avoids moving Products when the operating system classification changes.

One Product MUST be associated with exactly one Defender machine ID in local state. An unrelated Product with the same display name MUST NOT be adopted automatically.

## 3.7 Finding lifecycle fields

Fields used by the synchroniser include:

- `active`;
- `is_mitigated`;
- `mitigated`;
- `verified`;
- `false_p`;
- `out_of_scope`;
- `risk_accepted`;
- `unique_id_from_tool`.

Severity mapping:

| Severity | Numerical severity |
|---|---|
| Critical | S0 |
| High | S1 |
| Medium | S2 |
| Low | S3 |
| Info | S4 |

The service SHOULD send `numerical_severity` consistently. Whether it is mandatory MUST be verified against the target DefectDojo schema.

`found_by` MUST use the representation required by the target schema, normally a list of resolved integer identifiers rather than a test-type name.

`vulnerability_ids` MUST use the target schema's object representation. Where the schema expects `VulnerabilityId` objects, send:

```json
{
  "vulnerability_ids": [
    { "vulnerability_id": "CVE-2026-42769" }
  ]
}
```

## 3.8 Endpoint host sanitisation

Endpoint hosts MUST contain only characters accepted by the target DefectDojo schema. The canonical sanitisation algorithm is:

1. trim Unicode whitespace;
2. replace every maximal sequence of disallowed characters with `-`;
3. strip leading/trailing `-` and `.`;
4. if empty, use `device-{first12(machine_id_hash)}`;
5. if longer than the target maximum, truncate on a valid UTF-8 boundary and append `-{first12(machine_id_hash)}`;
6. preserve the original hostname separately in state/description.

Sanitised hostname is display metadata and MUST NOT be used as durable identity.

---

# 4. Data mapping and identity rules

## 4.1 Canonical occurrence identity

Construct a canonical tuple from:

```text
version = "v1"
machine_id
software_vendor or "UNKNOWN-VENDOR"
software_name or "UNKNOWN-SOFTWARE"
software_version or "UNKNOWN-VERSION"
cve_id or "NO-CVE"
```

Components MUST be normalised deterministically but MUST NOT be lossy. Recommended normalisation:

- trim surrounding whitespace;
- preserve case in stored metadata;
- compare machine ID and CVE case-insensitively;
- use length-prefixed canonical serialisation to avoid delimiter collisions.

The DefectDojo identifier SHOULD be a stable hash:

```text
defender-xdr:v1:sha256:<hex(sha256(canonical_tuple))>
```

The state database MUST also retain the original tuple fields for diagnostics and migration.

The hash form avoids length, delimiter, and unsafe-character issues. Changing the identity algorithm requires a schema/data migration and a new version prefix.

## 4.2 Finding fields

| Finding field | Mapping |
|---|---|
| `title` | `"{cve-or-NO-CVE} on {softwareName} {softwareVersion} [{deviceName}]"`, UTF-8 safely truncated to the target limit |
| `severity` | Critical/High/Medium/Low; Informational, null, or unknown → Info |
| `numerical_severity` | S0–S4 mapping from §3.7 |
| `date` | `firstSeenTimestamp` date when valid; otherwise event date; otherwise run date |
| `description` | Source system, device as a Defender XDR machine-page markdown link, vendor, software/version, CVE, severity, CVSS, exploitability, first/last seen, disk/registry paths, RBAC group, end-of-support status/date and CVE mitigation status when available |
| `mitigation` | Recommended update/KB when available; otherwise vendor-guidance text; `recommendedSecurityUpdateUrl` appended as a markdown link when present |
| `unique_id_from_tool` | Canonical hashed occurrence identity from §4.1 |
| `found_by` | Resolved Test Type/tool identifier(s), schema-compatible representation |
| `static_finding` | `false` (SAST tick is never set on imported findings) |
| `dynamic_finding` | `false` |
| `known_exploited` | `true` for `ExploitIsPublic`, `ExploitIsVerified`, or `ExploitIsInKit`; otherwise `false` |
| `file_path` | `diskPaths` + `registryPaths` joined when either is present; omitted otherwise. Values exceeding DefectDojo's 4000-character limit are capped at a whole-path boundary (a single oversized path is UTF-8 truncated) |
| `component_name` | `softwareName` |
| `component_version` | `softwareVersion` |
| `vulnerability_ids` | CVE object list when present; empty/omitted otherwise |
| `endpoints` | Machine Endpoint ID only in legacy Endpoint mode; omitted otherwise |
| `verified` | Derived by §4.3 unless manual-exception preservation forbids updating it |
| `active` | Lifecycle-controlled |
| `is_mitigated` | Lifecycle-controlled |
| `mitigated` | Lifecycle-controlled |

Payload builders MUST omit absent optional fields rather than fabricate empty values, unless the target API requires explicit null.

## 4.3 Exploit verification

Map `exploitabilityLevel` using exact, case-insensitive matching after trimming:

| Defender value | `known_exploited` | `verified` |
|---|---|---|
| `NoExploit` | false | false |
| `ExploitIsPublic` | true | false |
| `ExploitIsVerified` | true | true |
| `ExploitIsInKit` | true | false |

`isExploitAvailable` MUST NOT override these flags; it remains description metadata.
Missing levels default both flags to false. Unknown levels also default both flags
to false and emit a warning without logging the raw value. Existing manual-exception
preservation and Fixed-event lifecycle rules still apply.

## 4.4 Description hygiene

Descriptions MUST NOT include access tokens, or secrets.

Null values SHOULD be omitted. Descriptions SHOULD be deterministic so unchanged source records produce unchanged PATCH payloads.

## 4.5 Product description

Product description SHOULD include:

- Defender machine ID as a markdown link to the Defender XDR machine page
  (`https://security.microsoft.com/machines/v2/{machineId}/overview`);
- original hostname;
- OS platform, `version`, OS build, OS version and architecture;
- last seen time;
- onboarding, health and managed-by status where present;
- synchroniser ownership marker;
- the sync-owned `Defender inventory status: ` line (§7.6).

Descriptions are capped at 4000 bytes on a UTF-8 boundary. The status and ownership
marker precede other metadata so truncation does not remove machine ownership.
It MUST NOT include host evidence paths or secrets.

---

# 5. Vulnerability lifecycle state machine

## 5.1 Supported statuses

Status comparison is case-insensitive after trimming.

| Source status | Behaviour |
|---|---|
| New | Create if absent; otherwise refresh/reopen according to policy |
| Updated | Same as New |
| Fixed | Mitigate an existing Finding; do not create a closed Finding |

Missing or unknown status MUST skip the row, increment the invalid-row counter,
and leave the cursor unchanged for that row. The run MUST NOT abort on such rows.

## 5.2 Event validation and ordering

Every delta event MUST have:

- a valid occurrence identity;
- a non-empty source event `id`;
- a valid timezone-aware `eventTimestamp`;
- a supported status;
- a resolvable machine.

A Delta row failing any of these checks MUST be skipped and counted as invalid;
it MUST NOT abort the run. The invalid-row count is reported in the run summary
(§10.2) and MUST NOT advance the cursor. Each skipped row MUST be logged with
safe values only (§10.3).

Events MUST be normalised and sorted by:

```text
(eventTimestamp, eventId, normalisedStatus)
```

State stores:

```text
last_event_timestamp
last_event_id
last_event_status
```

An event is stale when its ordering tuple is less than or equal to the stored tuple. A stale event causes:

- no DefectDojo call;
- no Finding mapping change;
- no per-occurrence timestamp update;
- increment of the deduplicated/skipped counter.

Same-timestamp events MUST be resolved as a group before application, including RBAC moves from §2.6.

## 5.3 New and Updated

### Finding absent

Create with:

```text
active=true
is_mitigated=false
```

plus §4 fields. The `mitigated` timestamp is server-managed and never sent (editing it requires DefectDojo Pro `EDITABLE_MITIGATED_DATA`; community servers reject it).

### Ordinary Finding present

An ordinary Finding has none of `false_p`, `out_of_scope`, or `risk_accepted` set.

- If inactive or mitigated, reopen with `active=true`, `is_mitigated=false`. The `mitigated` timestamp is server-managed and never sent (editing it requires DefectDojo Pro `EDITABLE_MITIGATED_DATA`; community servers reject it).
- Refresh descriptive fields, severity, component data, vulnerability IDs, endpoint, mitigation, and `verified`.
- If active, refresh in place.

### Manually exceptioned Finding present

If any manual exception flag is true:

- refresh descriptive, component, reference, and severity fields only;
- MUST NOT reopen;
- MUST NOT clear or set `false_p`, `out_of_scope`, or `risk_accepted`;
- MUST omit `active`, `is_mitigated`, `mitigated`, `verified`, and all exception flags from PATCH.

The remote Finding MUST be read before constructing this PATCH; cached exception flags alone are insufficient.

## 5.4 Fixed

If the Finding exists, PATCH:

```text
active=false
is_mitigated=true
verified=false
```

Also update mitigation guidance when a recommended update or KB is present.

The `mitigated` timestamp is server-managed and never sent: editing it requires DefectDojo Pro `EDITABLE_MITIGATED_DATA`, and community editions reject the field with HTTP 400. The source event time is therefore not written to `mitigated`; the server records its own mitigation time.

A Fixed event closes only its exact occurrence identity. It MUST NOT close another software/version occurrence sharing the same CVE.

If no Finding exists, perform a handled no-op and persist the source event ordering tuple. Do not create an already-closed Finding.

## 5.5 Manual exceptions on Fixed

A Fixed event MAY mark a manually exceptioned Finding mitigated because Defender reports that the underlying occurrence is no longer present; however, the service MUST NOT clear the exception flags. The PATCH MUST omit all exception fields.

## 5.6 Stale mapping repair

When an update of a stored Finding ID returns 404:

1. delete the local ID mapping inside the current local transaction;
2. re-resolve by `test_id + unique_id_from_tool`;
3. if one match exists, store it and retry the intended PATCH once;
4. if no match exists:
   - New/Updated: create and store it;
   - Fixed: handled no-op;
5. if multiple matches exist, abort as ambiguous.

## 5.7 Remote manual deletion and create races

A create operation that times out or returns a retryable ambiguous response MUST be followed by natural-key resolution before another create attempt. This rule prevents duplicate Findings after server-side commit/client-side response loss.

---

# 6. Cursor, baseline, and idempotency semantics

## 6.1 Cursor values

Persist:

- `delta_cursor` — query boundary used for Defender delta;
- `last_successful_poll_at` — local observability timestamp;
- `cursor_updated_at`.

The source cursor MUST be monotonic; it MUST never move backwards.

## 6.2 Existing cursor

For each Delta run:

```text
requested_since = max(persisted_cursor, now - max_lookback)
```

If clamped, emit a warning and metric. Clamping does not mutate the persisted cursor until the run succeeds.

## 6.3 Cursor advancement

After every fetched event has succeeded or been safely deduplicated:

```text
candidate = floor_to_second(max(eventTimestamp)) - overlap
cursor_after = max(cursor_before, candidate)
```

Default overlap is one second.

The cursor and all per-occurrence event watermarks MUST commit atomically in the same SQLite transaction.

Any abort leaves the persisted cursor and event watermarks unchanged.

## 6.4 Empty delta

If Delta returns no events:

- leave `delta_cursor` unchanged;
- update `last_successful_poll_at`;
- emit a successful zero-event summary.

The service MUST NOT invent a source watermark from local time.

## 6.5 Baseline semantics

Baseline runs only when:

- no delta cursor exists;
- `SYNC_RUN_BASELINE=true`.

Baseline rows are current-state rows and are upserted using §4.1 identity. They do not carry a source event watermark.

Baseline MUST NOT overwrite manual exception flags or reopen manually exceptioned Findings.

A baseline failure leaves bootstrap incomplete and MUST NOT establish the initial cursor.

## 6.6 Idempotency boundary

SQLite and DefectDojo cannot participate in one distributed transaction. Therefore:

- remote writes may succeed before local state commits;
- a failed run may repeat already-applied writes;
- every remote write path MUST be idempotent or reconciled by scoped natural-key lookup;
- PATCH payloads SHOULD be deterministic;
- cursor advancement is the final commit point.

---

# 7. Device synchronisation semantics

## 7.1 Machine identity

The Defender machine `id` is authoritative and immutable for mapping purposes. The state store maps:

```text
machine_id -> product_id, engagement_id, test_id, endpoint_id,
              original_hostname, sanitised_hostname,
              last_inventory_snapshot_id, deactivated_at
```

Product lookup MUST use the stored machine mapping. Product name alone MUST never establish ownership.

## 7.2 Unmapped device IDs

A vulnerability row's `deviceId` MUST match `machine_mapping.machine_id`. Hostname is display metadata and MUST NOT establish or substitute identity. If no mapping exists, the row is skipped as an unresolved device reference.

## 7.3 Active filter

The Defender machine property is `healthStatus`, not `healthState`.

- missing/null `healthStatus` → eligible;
- case-insensitive `Active` → eligible;
- any explicit non-Active value, including `Inactive` or `ImpairedCommunication` → not part of the active set.

Machines with `isExcluded=true` are never imported, regardless of `healthStatus`; the §7.4 sweep
may mark their existing mappings and managed Product descriptions inactive, without changing
Product business lifecycle.

The raw status SHOULD still be retained as product metadata for mapped devices.

### Configurable onboarding filter

`SYNC_ALLOWED_ONBOARDING_STATUSES` MAY restrict devices by `onboardingStatus`.
Entries are comma-separated, trimmed, and matched exactly case-insensitively;
empty entries are ignored. An empty/unset allowlist MUST allow every onboarding
status, including missing/unknown values, subject to existing health/exclusion checks.
A nonempty allowlist MUST skip devices whose status is missing or unlisted in
Assets, Baseline, and Delta, including previously mapped devices. Filtered devices
MUST be counted/logged and MUST NOT be marked inactive, have their findings closed,
or have mappings deleted solely due to filtering. Becoming allowed again resumes
sync using existing mappings. Devices absent from a complete inventory remain
subject to §7.4. Configuration is read once at startup.

## 7.4 Complete-snapshot requirement

Deactivation is a mark-and-sweep operation and MUST occur only after the entire inventory has been fetched successfully.

At phase start, generate `inventory_snapshot_id`. Every eligible machine processed is marked with this ID. Only after:

- all pages succeed;
- pagination terminates normally;
- no page cap or repeated link is encountered;
- all eligible machines are synchronised;

may the service mark mapped machines outside the snapshot inactive in SQLite and their
managed Product descriptions. Already-inactive mappings MUST also be reconciled so upgrades
or interrupted runs cannot leave stale descriptions; preserve their original deactivation time.

Any inventory failure MUST skip the deactivation sweep.

An optional mass-deactivation safety threshold MAY abort the sweep when the active population drops unexpectedly; if implemented, it MUST be configurable and tested.

## 7.5 Rename

For the same machine ID with a changed hostname:

- PATCH Product name;
- PATCH Endpoint host only in legacy Endpoint mode;
- update original and sanitised host in state;
- retain Product, Engagement, Test, Finding, and Endpoint identities.

No duplicate Product or Endpoint may be created.

## 7.6 Offboard and re-onboard

Product business lifecycle is operator-managed. The sync MUST NOT send Product `active`
or `lifecycle` fields on creation, inactivity, or return. In particular, temporary
`ImpairedCommunication` does not mean the Product should be retired.

After a complete snapshot:

- mapped machine outside the active set → set the managed description line to
  `Defender inventory status: Inactive (outside active inventory)` and set
  `deactivated_at` if it was not already set;
- eligible/returning machine → set the line to `Defender inventory status: Active`,
  refresh eligible-machine metadata, and clear `deactivated_at` when present.

The status line MUST be replaced, not duplicated. On inactivity, preserve the remaining
last-known metadata, subject to the description length limit. Skip unchanged description
PATCHes. Persist a status transition only after the required remote operations succeed;
a failed PATCH MUST NOT mark the machine inactive locally. No schema migration is needed:
`deactivated_at` continues to represent local inventory status, not Product retirement.

Findings and Product/Engagement/Test identities are retained. Finding lifecycle remains
controlled by vulnerability events, independently of device activity.

Summary `deactivated`/`reactivated` counters describe local inventory-status transitions,
not changes to Product business lifecycle.

## 7.7 Metadata refresh

For every mapped active machine, refresh Product description when source metadata differs. Include OS platform/version, source hostname, machine ID, and last seen. Do not create a new Product when `osPlatform` changes.

## 7.8 Missing or invalid hostname

If `computerDnsName` is empty or sanitises to empty, derive a stable display host from the machine ID hash. This fallback MUST be deterministic across runs.

## 7.9 Machine tags

Non-empty Defender `machineTags` MUST be added to the machine's Product during every Assets phase, including for already-mapped machines. Spaces in Defender tags MUST be replaced with underscores before sending them to DefectDojo. Existing DefectDojo tags MUST be preserved, and tags absent from Defender MUST NOT be removed. Duplicate normalized Defender tags SHOULD be ignored, and a Product PATCH SHOULD be skipped when no tags are missing.

## 7.10 Device criticality

Defender `deviceValue` MUST map to Product `business_criticality` as `Low` → `low`, `Normal` → `medium`, and `High` → `high`. The mapped value MUST be set when creating a Product and updated during every Assets phase when it differs. Missing or unknown values MUST leave Product criticality unchanged; DefectDojo's `very low` value is never selected.

---

## 7.11 Tag-based SLA selection

`SLA.config.yml` MAY contain an optional top-level `tag_mappings` list of
`{tag, sla}` rules. Tags MUST be nonempty and unique after trimming, SLA names
MUST reference declared definitions, and unknown rule fields MUST fail startup.
Missing/empty rules retain Device Value behavior. Rule order MUST be preserved.

The first exact, case-sensitive match against effective Product tags (existing
manual/retained tags plus newly synchronized Defender tags) MUST select the SLA,
overriding Device Value. No matching tag MUST fall back to existing Device Value
selection; if neither mapping resolves, preserve the existing assignment. This
applies to new, recovered, active, and inactive mapped Products, subject to the
onboarding filter. New/recovered Products MUST receive the selected SLA before
Engagement/Test provisioning. Unchanged SLA assignments MUST NOT be PATCHed.
Tags and SLA changes SHOULD share one PATCH. Existing SLA definitions remain
create-only and configuration is resolved once at startup. Additively retained
tags continue participating until removed from the Product.

# 8. Failure, consistency, and reliability semantics

## 8.1 Abort conditions

Baseline or Delta MUST abort on:

- invalid occurrence identity in a Baseline row;
- unresolved or ambiguous device reference;
- ambiguous DefectDojo natural-key lookup;
- malformed or cross-origin pagination link;
- HTTP failure after retries;
- unexpected HTML/non-JSON protocol response;
- state persistence failure;
- lock loss or database corruption.

Per-row errors MUST NOT be silently swallowed: malformed Delta rows are skipped
and counted per §5.2 (never aborting), while every other per-row error must be
surfaced, counted, and logged with safe values.

## 8.2 Retry policy

Retryable conditions:

- HTTP 408, 429, 500, 502, 503, 504;
- connection reset/refused where transient;
- DNS/network timeout;
- request/response timeout.

Default retry policy:

- maximum 5 attempts total;
- exponential backoff beginning near 1 second;
- cap near 60 seconds;
- full jitter;
- honour valid `Retry-After` values, using the larger of server delay and calculated delay where appropriate.

Do not automatically retry other 4xx responses except the single forced-refresh retry for Defender 401.

The retry layer MUST inspect raw status and headers before converting responses into errors.

## 8.3 Request safety

- GET and PATCH are retryable under the policy.
- POST is retryable only with post-failure natural-key reconciliation.
- Redirects MUST NOT forward credentials across origins.
- Request bodies and authorisation headers MUST be redacted from diagnostics.

## 8.4 Exit codes

One-shot mode:

| Result | Exit code |
|---|---:|
| Success | 0 |
| Run failure | 1 |
| Startup/configuration/lock failure | 2 |

Loop mode:

- a per-run failure is logged and retried at the next interval;
- graceful SIGINT/SIGTERM stops after cancelling or safely completing the current operation and exits 0;
- unrecoverable startup failure exits non-zero.

## 8.5 Single instance

Acquire an exclusive non-blocking OS file lock on a lock file adjacent to `STATE_DB_PATH` before opening operational workflows. If held, refuse startup. Keep the file descriptor alive for the process lifetime.

## 8.6 Local transactions

Do not hold an SQLite write transaction open for the entire duration of large network fetches.

Recommended pattern:

1. fetch/validate a page or stage source rows;
2. perform remote operations with deterministic reconciliation;
3. accumulate local changes;
4. atomically commit mappings, event watermarks, run status, and cursor at phase completion.

If staging is used, staged rows MUST be associated with a run ID and cleaned/recovered deterministically.

## 8.7 Graceful shutdown

On shutdown:

- stop starting new pages/rows;
- do not advance the cursor for an incomplete phase;
- roll back uncommitted local state;
- release resources and lock;
- ensure secrets are dropped without debug output.

---

# 9. Configuration

## 9.1 Variables

| Variable | Default | Requirement |
|---|---|---|
| `DEFENDER_TENANT_ID` | — | Required |
| `DEFENDER_CLIENT_ID` | — | Required |
| `DEFENDER_CLIENT_SECRET` | — | Required unless secret file configured |
| `DEFENDER_CLIENT_SECRET_FILE` | — | Optional secret-file alternative |
| `DEFENDER_API_URL` | `https://api-eu.security.microsoft.com` | HTTPS origin |
| `DEFENDER_SCOPE` | `https://api.securitycenter.windows.com/.default` | Token scope |
| `DEFENDER_MACHINE_PAGE_SIZE` | `10000` | `1..=10000` |
| `DEFENDER_VULNERABILITY_PAGE_SIZE` | `25000` | `1..=200000` |
| `DD_URL` | — | Required |
| `DD_API_TOKEN` | — | Required unless token file configured |
| `DD_API_TOKEN_FILE` | — | Optional secret-file alternative |
| `DD_ALLOW_INSECURE_HTTP` | `false` | Explicit non-loopback HTTP override |
| `DD_CA_BUNDLE_PATH` | — | Optional custom CA bundle |
| `DD_PAGE_SIZE` | `1000` | DefectDojo DRF list page size (`1..=10000`) |
| `DD_PRODUCT_TYPE_NAME` | `Defender XDR` | Shared Product Type |
| `DD_PRODUCT_DESCRIPTION` | `Managed by Defender XDR sync` | Base description |
| `DD_ENGAGEMENT_NAME` | `Defender XDR Sync` | Per-Product Engagement name |
| `DD_TEST_NAME` | `Microsoft Defender XDR Scan` | Per-Engagement Test name |
| `DD_TEST_TYPE_NAME` | `Microsoft Defender XDR Scan` | Test Type/tool lookup name |
| `DD_ENVIRONMENT_NAME` | `Development` | Development Environment name |
| `SYNC_INTERVAL_SECONDS` | `3600` | `0` = one-shot |
| `SYNC_DELTA_MAX_LOOKBACK_HOURS` | `336` | Positive; MUST NOT exceed 336 |
| `SYNC_CURSOR_OVERLAP_SECONDS` | `1` | Non-negative |
| `SYNC_RUN_BASELINE` | `true` | Bootstrap baseline switch |
| `SYNC_ALLOWED_ONBOARDING_STATUSES` | empty | Comma-separated API onboarding-status allowlist; empty/unset disables filtering |
| `SYNC_MAX_PAGES` | `10000` | Positive pagination guard |
| `STATE_DB_PATH` | `./defender_dojo_sync.sqlite` | Writable parent directory |
| `LOG_LEVEL` | `INFO` | Valid tracing level/filter |
| `HTTP_CONNECT_TIMEOUT_SECONDS` | `10` | Positive |
| `HTTP_REQUEST_TIMEOUT_SECONDS` | `120` | Positive |
| `HTTP_MAX_ATTEMPTS` | `5` | Positive |

## 9.2 Secret precedence

For each secret:

- exactly one of direct value or file path SHOULD be set;
- if both are set, startup MUST fail as ambiguous;
- file content has one trailing CR/LF removed and is otherwise preserved;
- empty secret files are invalid;
- secret values MUST use redacted/secret wrapper types.

## 9.3 Startup validation

Collect and report all validation errors in one message. Validate at least:

- required values;
- mutually exclusive secret sources;
- numeric ranges;
- absolute valid URLs;
- HTTPS requirements;
- writable state directory;
- API origins and allow-lists;
- sensible timeout relationships.

`.env` loading MAY strip one pair of matching surrounding single or double quotes. It MUST NOT perform shell expansion.

## 9.4 Startup connectivity and contract checks

Before the first run, the service SHOULD verify:

- Defender token acquisition;
- Defender machine endpoint access;
- DefectDojo authentication;
- resolution or permitted creation of configured reference entities;
- target Finding payload compatibility in integration tests, not by creating production test data at startup.

---

# 10. Logging, metrics, and security

## 10.1 Structured logging

Logs SHOULD be structured JSON in production and human-readable in local development.

Every run and phase MUST include:

```text
run_id
phase
started_at
finished_at
outcome
```

Per-row logs may include only safe values such as hashed occurrence key, source event ID hash, phase, and HTTP status.

## 10.2 Summary lines

Examples:

```text
run summary: phase=delta processed=42 created=5 refreshed=10 reopened=2 mitigated=3 fixed_absent=1 deduplicated=21 invalid=0 failed=0 cursor_before=... cursor_after=... duration_ms=1834
run summary: phase=assets seen=805 excluded=12 eligible=800 synced=800 renamed=2 deactivated=1 reactivated=0 failed=0 snapshot_complete=true duration_ms=12003
run summary: phase=baseline processed=12000 created=9000 refreshed=3000 failed=0 duration_ms=912345
```

A failed phase MUST also emit a summary with `outcome=failed` and unchanged cursor values.

Every summary carries an additive `duration_ms` field (elapsed wall time of the phase).

## 10.3 Log hygiene

Never log:

- Defender access tokens;
- Defender client secret;
- DefectDojo API token;
- authentication request bodies;
- raw Defender vulnerability rows;
- `diskPaths` or `registryPaths`;
- complete HTTP headers;
- complete error objects that may embed request data.

Implement central redaction and test it.

## 10.4 Metrics

Recommended counters/gauges:

```text
sync_runs_total{outcome}
sync_phase_duration_seconds{phase}
defender_requests_total{endpoint,status}
defectdojo_requests_total{endpoint,status}
http_retries_total{system,status}
machines_synced_total
machines_deactivated_total
findings_created_total
findings_refreshed_total
findings_reopened_total
events_invalid_total
findings_mitigated_total
events_deduplicated_total
rbac_moves_resolved_total
cursor_lag_seconds
last_successful_run_timestamp
```

Metric labels MUST avoid machine IDs, hostnames, CVEs, event IDs, or other unbounded/high-cardinality values.

## 10.5 Security controls

- Use TLS verification by default.
- Reject cross-origin pagination and credential forwarding.
- Apply least-privilege application permissions.
- Open the state database and lock file with restrictive permissions where supported.
- Do not store access tokens or client secrets in SQLite.
- Avoid core-dump or panic output containing secrets.
- Return generic external errors while retaining safe structured diagnostic context.

---

# 11. Acceptance tests — behavioural oracle

The implementation is complete only when all tests below are demonstrably satisfied.

## Lifecycle

1. New occurrence absent → Finding created active and not mitigated.
2. New/Updated ordinary active occurrence → same Finding refreshed.
3. Updated occurrence absent → Finding created.
4. Fixed occurrence present → inactive, mitigated, with the timestamp server-managed (editing `mitigated` requires DefectDojo Pro `EDITABLE_MITIGATED_DATA`, so the source mitigation time is never written).
5. Fixed occurrence absent → no Finding created; event watermark persisted.
6. Newer New/Updated after Fixed → ordinary Finding reopened.
7. `false_p`, `out_of_scope`, or `risk_accepted` Finding is never reopened automatically and flags are preserved.
8. Fixed does not clear manual exception flags.
9. Stale ordering tuple → no DefectDojo write and no occurrence-state mutation.
10. Same CVE in two packages creates two occurrence identities.
11. Fixed for one package does not close the other package's Finding.

## Event ordering and RBAC

12. Same timestamp events resolve deterministically by event ID/status grouping.
13. RBAC `Fixed + New` pair for the same occurrence/time leaves the Finding active.
14. Unknown status aborts and leaves cursor unchanged.
15. Missing/invalid timestamp aborts and leaves cursor unchanged.
16. Missing event ID is skipped and counted; the cursor is unchanged.

## Cursor and baseline

17. Failed run leaves cursor exactly unchanged.
18. Successful run advances to `floor(max_event_time) - overlap`, never backwards.
19. Overlap replay is deduplicated.
20. Cursor older than configured lookback is clamped for the request.
21. Empty Delta leaves source cursor unchanged but updates successful poll time.
22. Fresh Baseline initialises cursor from `bootstrap_started_at - overlap`.
23. Historical pre-bootstrap Delta event cannot regress a fresh Baseline.
24. Failed Baseline does not create the bootstrap cursor.

## Devices

25. `healthStatus=Active` → eligible.
26. `healthStatus=Inactive` → skipped.
27. Missing `healthStatus` → eligible.
28. Implementation does not incorrectly expect `healthState`.
29. Rename PATCHes Product and, only in legacy Endpoint mode, Endpoint without creating duplicates.
30. OS change updates metadata without moving/duplicating the Product.
31. Missing machine after a complete snapshot updates the managed Product description and local deactivation time; Product lifecycle and Findings remain untouched.
32. Returning machine restores the Active description and clears local deactivation time without writing Product `active` or `lifecycle`.
33. Existing Product with matching name but no machine mapping is not adopted.
34. Unmapped `deviceId` is skipped even when its hostname matches a mapped machine.
35. Empty/invalid hostname produces deterministic fallback.
36. Inventory page failure prevents the deactivation sweep.

## Defender pagination

37. Baseline and Delta initial requests use `pageSize`, not `$top`.
38. Machine request enforces `$top <= 10000`.
39. Page 2+ `@odata.nextLink` is followed without adding initial parameters.
40. Page 2+ 429 is retried.
41. Repeated next link aborts.
42. Page limit reached aborts.
43. Cross-origin next link is rejected without forwarding bearer token.

## DefectDojo resolution

44. Finding lookup is scoped by Test and `unique_id_from_tool`.
45. Zero matches creates; one updates; multiple abort.
46. All lookup pages are consumed as required.
47. Stored Finding ID returning 404 is dropped, re-resolved, and repaired.
48. POST timeout followed by successful natural-key resolution does not issue a duplicate POST.
49. `vulnerability_ids` serialises according to the pinned target schema.
50. `found_by` serialises according to the pinned target schema.
51. Missing trailing-slash/HTML response is diagnosed as a protocol/configuration error.
52. Cross-origin DRF `next` is rejected without forwarding the API token.

## Reliability, state, and shutdown

53. Finding PATCH retries 429/503 and succeeds after recovery.
54. One-shot success exits 0; run failure exits 1; startup/lock failure exits 2.
55. Second process using the same state DB refuses to start.
56. Aborted Delta rolls back cursor and event watermarks together.
57. Already-committed remote writes are safely reconciled on retry.
58. SIGINT/SIGTERM during an incomplete phase does not advance cursor.
59. Database migration is transactional and versioned.

## Configuration and security

60. Missing required variables are reported together.
61. Conflicting direct/file secret sources fail startup.
62. Out-of-range page sizes and lookback fail startup.
63. Non-loopback HTTP DefectDojo is rejected unless explicitly overridden.
64. Tokens, secrets, raw vulnerability rows, paths, and authorisation headers never appear in logs.
65. Unicode truncation/sanitisation never panics and always returns valid UTF-8.
66. Metric labels contain no high-cardinality device/vulnerability identifiers.
67. `isExcluded=true` machines are never imported; the sweep may mark their existing mappings/descriptions inactive, never retire their Products.
68. Captured API 3.1.101 schema passes mandatory validation and selects no-Endpoint mode before provisioning.
69. No-Endpoint mode skips creation/rename and omits Finding associations even with old mapped Endpoint IDs.
70. Environment lookup follows pagination without a `name` query filter and matches names locally.
71. Missing mandatory Finding fields still fail validation; Endpoint mode requires all optional write/association capabilities.
72. Already-inactive mappings gain a missing status description without resetting their timestamp or repeating unchanged PATCHes.
73. Failed eligible-machine synchronization prevents the inactive sweep; failed inactive-description PATCH leaves local status unchanged.

---

# 12. Appendix

## 12.1 Captured delta response shape

```json
{
  "@odata.context": "https://api-eu.securitycenter.microsoft.com/api/$metadata#Collection(microsoft.windowsDefenderATP.api.DeltaAssetVulnerability)",
  "value": [
    {
      "id": "0011ed41ba64805d9c7dc92b3bc74f5fb2ac90fe_openssl_openssl_3.4.4.0_CVE-2026-42769",
      "deviceId": "0011ed41ba64805d9c7dc92b3bc74f5fb2ac90fe",
      "deviceName": "marrino-888g8.domain.it",
      "osPlatform": "Windows11",
      "osVersion": "10.0.26200.8655",
      "softwareVendor": "openssl",
      "softwareName": "openssl",
      "softwareVersion": "3.4.4.0",
      "cveId": "CVE-2026-42769",
      "vulnerabilitySeverityLevel": "Low",
      "recommendedSecurityUpdate": "CVE-2026-42769",
      "lastSeenTimestamp": "2026-07-09 15:16:44",
      "firstSeenTimestamp": "2026-06-16 00:35:10",
      "exploitabilityLevel": "NoExploit",
      "cvssScore": 3.3,
      "securityUpdateAvailable": true,
      "status": "Updated",
      "eventTimestamp": "2026-07-10T03:30:05.445216Z"
    }
  ]
}
```

## 12.2 Baseline row shape

Baseline uses the same descriptive fields but has no `status` or `eventTimestamp`. It may include:

```text
rbacGroupId
rbacGroupName
osArchitecture
diskPaths
registryPaths
recommendationReference
securityUpdateAvailable
```

Evidence-path fields are ignored for mapping and excluded from logs and Finding descriptions.

## 12.3 Machine row shape

Important `/api/machines` fields:

```text
id
computerDnsName
osPlatform
osVersion
lastSeen
healthStatus
machineTags
onboardingStatus
osArchitecture
version
```

The correct field name is `healthStatus`.

## 12.4 Recommended SQLite schema

```sql
CREATE TABLE schema_version (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE cursor_state (
    name TEXT PRIMARY KEY,
    value TEXT,
    last_successful_poll_at TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE machine_mapping (
    machine_id TEXT PRIMARY KEY,
    product_id INTEGER NOT NULL,
    engagement_id INTEGER NOT NULL,
    test_id INTEGER NOT NULL,
    endpoint_id INTEGER,
    original_hostname TEXT,
    sanitised_hostname TEXT NOT NULL,
    os_platform TEXT,
    os_version TEXT,
    last_inventory_snapshot_id TEXT,
    deactivated_at TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE finding_mapping (
    occurrence_key TEXT PRIMARY KEY,
    identity_version INTEGER NOT NULL,
    machine_id TEXT NOT NULL,
    software_vendor TEXT,
    software_name TEXT,
    software_version TEXT,
    cve_id TEXT,
    finding_id INTEGER,
    last_event_timestamp TEXT,
    last_event_id TEXT,
    last_event_status TEXT,
    updated_at TEXT NOT NULL,
    FOREIGN KEY(machine_id) REFERENCES machine_mapping(machine_id)
);

CREATE TABLE sync_run (
    run_id TEXT PRIMARY KEY,
    mode TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    outcome TEXT NOT NULL,
    cursor_before TEXT,
    cursor_after TEXT,
    safe_error_code TEXT
);
```

Actual migrations MAY add staging and statistics tables.

## 12.5 Recommended Rust structure (informative)

```text
src/
├── main.rs
├── app.rs
├── config.rs
├── error.rs
├── telemetry.rs
├── lock.rs
├── domain/
│   ├── machine.rs
│   ├── vulnerability.rs
│   ├── identity.rs
│   ├── lifecycle.rs
│   └── cursor.rs
├── defender/
│   ├── auth.rs
│   ├── client.rs
│   ├── models.rs
│   ├── pagination.rs
│   └── normalise.rs
├── defectdojo/
│   ├── client.rs
│   ├── models.rs
│   ├── resolver.rs
│   └── payload.rs
├── state/
│   ├── migrations.rs
│   ├── repository.rs
│   └── sqlite.rs
└── sync/
    ├── assets.rs
    ├── baseline.rs
    ├── delta.rs
    └── summary.rs
```

Suggested crates:

```text
tokio
reqwest with rustls
serde / serde_json
chrono
url
sqlx with SQLite
tracing / tracing-subscriber
secrecy
thiserror
fs2
sha2
uuid
clap
```

Lifecycle decisions SHOULD be implemented as pure domain functions returning actions such as Create, Refresh, Reopen, Mitigate, IgnoreStale, and FixedAbsent. HTTP and persistence adapters then execute those decisions.

## 12.6 Authoritative references

- Microsoft Defender export documentation: https://learn.microsoft.com/en-us/defender-endpoint/api/get-assessment-software-vulnerabilities
- Microsoft Defender machine API: https://learn.microsoft.com/en-us/defender-endpoint/api/get-machines
- DefectDojo API v2 documentation: https://docs.defectdojo.com/automation/api/api-v2-docs/
- Target instance OpenAPI schema: `{DD_URL}/api/v2/oa3/schema/`

The captured production payloads and the target DefectDojo OpenAPI schema take precedence over assumptions where the public documentation and deployed version differ. Any such divergence MUST be captured by a contract test and documented before release.
