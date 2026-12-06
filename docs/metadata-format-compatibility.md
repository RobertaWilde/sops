# SOPS metadata format versioning and compatibility

This document describes how SOPS identifies the **metadata format version** of
encrypted files and provides bidirectional compatibility: legacy (v1) files keep
reading unchanged, v2 files are understood natively, and a v2 file can be
deliberately downgraded to the v1 wire format with an explicit report of every
field that is renamed, defaulted, dropped or blocked.

The implementation lives in the [`metacompat`](../metacompat) package and is
consulted at the single metadata choke points used by every store
(`stores.ExtractMetadata` on read and `stores.SerializeMetadata` on write).
The CLI exposes the same table through `sops metadata-compat`.

## The compatibility table

The contract is a four-column table produced for every inspected file:

| 文件 File | 元数据版本 Metadata version | 字段映射 Field mapping | 兼容性 Compatibility |
| --- | --- | --- | --- |
| `prod/app.yaml` | v1 (no marker) | `unencrypted_suffix (v1 canonical; v2 name unencrypted_path_suffix)` | OK legacy v1 readable |
| `prod/new.yaml` | v2 | `unencrypted_path_suffix → unencrypted_suffix (v2 name maps to v1 canonical); +mac_algorithm` | OK downgrade to v1; 1 note(s) |
| `archive/future.yaml` | v42 (unknown) | all fields identity-mapped | REJECT unknown version v42; 2 finding(s) |
| `mixed/quorum.yaml` | v2 | `key_groups[].quorum (v2 extension)` | BLOCKED downgrade; 1 incompatible field(s) |

The rows are `metacompat.FileReport` values aggregated into a
`metacompat.BatchReport`. `BatchReport.MarkdownTable()` renders exactly the
table above; `BatchReport.Markdown()` adds the per-field explicit
explanations and migration resolutions. The same data is available as JSON
with `sops metadata-compat --json`.

## Metadata format versions

The metadata **format** version is distinct from the SOPS tool version stored
in the legacy `version` metadata field (for example `3.12.0`).

- **v1 (`FormatV1 = 1`)** — the historical SOPS metadata schema. Every file
  written before the upgrade has no `metadata_version` marker; absence is
  classified as v1. An explicit `metadata_version: 1` is also accepted.
- **v2 (`FormatV2 = 2`)** — the upgraded schema. It adds the
  `metadata_version: 2` marker, the `mac_algorithm` selector, renamed
  path-suffix wire keys (`unencrypted_path_suffix`,
  `encrypted_path_suffix`) and per-key-group `quorum` extensions.
- **Unknown** — a declared number outside `[1,2]` (for example `42`) or a
  non-numeric marker (`metadata_version: latest`) is reported as
  `FormatUnknown` and the read gate rejects it with an explicit migration
  error instead of silently misreading the file.

Version detection (`metacompat.DetectVersion`) is a single-pass,
dependency-free byte scan that understands the nested YAML/JSON `sops` block,
the INI `[sops]` section and the fully flattened `sops_metadata_version` key
used by dotenv. It never parses the whole document and never performs
cryptographic work.

## Field mapping table

`metacompat.DefaultFieldMappings()` is the structural
**metadata-version → field-mapping → compatibility** registry. It is the
single source of truth for both the read mapping and the write/downgrade
planner. The table below is rendered from that registry by
`SchemaTable.MarkdownTable()` (the Go tests assert the documentation contains
every row).

| Canonical field | Wire key in v1 | Wire key in v2 | Since | Downgrade to v1 | Compatibility note |
| --- | --- | --- | --- | --- | --- |
| `metadata_version` | `— (absent)` | `metadata_version` | v2 | rename/map | Absent in every legacy file; absence is interpreted as v1. Downgrade output omits the marker so pre-upgrade tools classify the file as legacy v1; an explicit `metadata_version: 1` is accepted on read. |
| `version` | `version` | `version` | v1 | keep | Records the SOPS release that wrote the file; unrelated to metadata format version. |
| `lastmodified` | `lastmodified` | `lastmodified` | v1 | keep | Required timestamp. |
| `mac` | `mac` | `mac` | v1 | keep | Required MAC. |
| `shamir_threshold` | `shamir_threshold` | `shamir_threshold` | v1 | keep | Global Shamir threshold. |
| `key_groups` | `key_groups` | `key_groups` | v1 | keep | Each group may contain pgp/kms/gcp_kms/hckms/azure_kv/hc_vault/age key lists. |
| `key_groups[].quorum` | `— (absent)` | `quorum` | v2 | block | v1 only supports the global `shamir_threshold` and has no per-group quorum; dropping quorum can change which key groups are required for recovery. |
| `pgp` | `pgp` | `pgp` | v1 | keep | PGP keys (single-group shorthand). |
| `kms` | `kms` | `kms` | v1 | keep | AWS KMS keys (single-group shorthand). |
| `gcp_kms` | `gcp_kms` | `gcp_kms` | v1 | keep | GCP KMS keys (single-group shorthand). |
| `hckms` | `hckms` | `hckms` | v1 | keep | Huawei Cloud KMS keys. |
| `azure_kv` | `azure_kv` | `azure_kv` | v1 | keep | Azure Key Vault keys. |
| `hc_vault` | `hc_vault` | `hc_vault` | v1 | keep | HashiCorp Vault keys. |
| `age` | `age` | `age` | v1 | keep | age recipients. |
| `unencrypted_suffix` | `unencrypted_suffix` | `unencrypted_path_suffix` | v1 | rename/map | Renamed in v2 to the path-oriented name; both names are accepted on read. |
| `encrypted_suffix` | `encrypted_suffix` | `encrypted_path_suffix` | v1 | rename/map | Renamed in v2 to the path-oriented name; both names are accepted on read. |
| `unencrypted_regex` | `unencrypted_regex` | `unencrypted_regex` | v1 | keep | Unencrypted key regex. |
| `encrypted_regex` | `encrypted_regex` | `encrypted_regex` | v1 | keep | Encrypted key regex. |
| `unencrypted_comment_regex` | `unencrypted_comment_regex` | `unencrypted_comment_regex` | v1 | keep | Unencrypted comment regex. |
| `encrypted_comment_regex` | `encrypted_comment_regex` | `encrypted_comment_regex` | v1 | keep | Encrypted comment regex. |
| `mac_only_encrypted` | `mac_only_encrypted` | `mac_only_encrypted` | v1 | keep | MAC-only encryption flag. |
| `mac_algorithm` | `— (absent)` | `mac_algorithm` | v2 | drop-with-default | v1 metadata has no algorithm selector and the v1 cipher always computes HMAC-SHA256, the v2 default. |

Each row declares its downgrade behavior: `keep` (identical wire key),
`rename/map` (the planner moves the value between version-specific wire names),
`drop-with-default` (the older format has an equivalent built-in default),
`drop` (metadata-only information loss, recorded explicitly) and `block`
(semantically incompatible; the write gate refuses unless lossy downgrade is
explicitly allowed).

## Read/write gating inside SOPS

- **Before read** — `stores.ExtractMetadata` decodes the metadata mapping and
  runs `metacompat.AssessMetadataMap`. An unknown declared version returns an
  `*metacompat.UnknownVersionError` (wrapping
  `metacompat.ErrUnknownMetadataVersion`) with the supported versions and a
  migration hint. Legacy unmarked files pass through with zero behavior
  change. v2 alias keys (`unencrypted_path_suffix`,
  `encrypted_path_suffix`) are normalized into the canonical
  `sops.Metadata.UnencryptedSuffix` / `EncryptedSuffix` fields.
- **Before write** — `stores.SerializeMetadata` builds the metadata map and
  calls `metacompat.PlanWrite` against the resolved target version. The target
  is `MetadataOpts.TargetFormatVersion` when set, otherwise
  `sops.Metadata.MetadataVersion` carried by the loaded tree, otherwise v1.
  Default writes therefore remain byte-compatible with historical SOPS
  output (the v1 marker and v2-only fields are omitted). A blocking field
  makes `SerializeMetadata` fail with a `*metacompat.BlockingFieldError`
  (wrapping `metacompat.ErrIncompatibleField`) listing every incompatible
  field and its resolution.

## CLI usage

Inspect one or more files and/or directories (mixed versions are summarized
per file):

```sh
sops metadata-compat /etc/sops/prod /etc/sops/archive
sops metadata-compat --json app.yaml
sops metadata-compat -r ./secrets
```

Compute a downgrade plan without modifying files:

```sh
sops metadata-compat --target 1 new.yaml                 # exits 1 if a blocking field exists
sops metadata-compat --target 1 --allow-lossy new.yaml  # plans removal of blocking extensions
sops metadata-compat --target 2 legacy.yaml              # plans the v2 upgrade mapping
```

The command prints the four-column table and the explicit field explanations.
It exits non-zero when any file declares an unknown version or the requested
plan has a blocking incompatibility, so it can be used in CI and migration
runbooks.

Scriptable migration while using the normal read-modify-write commands
(`rotate`, `updatekeys`, `edit`, ...):

```sh
# Downgrade a v2 file to the legacy v1 wire format on next save.
SOPS_METADATA_FORMAT_VERSION=1 sops rotate new.yaml
# Upgrade a legacy file to v2.
SOPS_METADATA_FORMAT_VERSION=2 sops rotate legacy.yaml
```

The environment variable is parsed by `metacompat.TargetFromEnv`
(`1`/`v1`/`legacy` and `2`/`v2`/`latest`); invalid values fail loudly.

## Go API

```go
import "github.com/getsops/sops/v3/metacompat"

// Fast bulk version triage (the 10k-file performance gate).
detections := metacompat.BatchDetect(documentBytes)

// Full file -> version -> mapping -> compatibility report.
batch, err := metacompat.InspectPaths(paths, metacompat.AssessOptions{
    Target: metacompat.FormatV1, // compute a downgrade plan
})
fmt.Println(batch.Markdown())

// Directory with mixed versions.
dirBatch, err := metacompat.InspectDirectory("./secrets", metacompat.DirectoryOptions{})

// Programmatic downgrade of a decoded metadata map.
plan, err := metacompat.DowngradeDocument(metadataMap, false, nil)
if err != nil { // *BlockingFieldError unless AllowLossy
    log.Fatal(err)
}
emit(plan.Document)
```

## Edge cases covered by tests

- **Unknown version** — `metadata_version: 99` / `77` and non-numeric markers
  produce `StatusUnknownVersion`, a wrapped `UnknownVersionError`, and an
  explicit migration message; the CLI and the stores read gate reject them.
- **Missing fields** — absent required metadata (`lastmodified`, `mac`,
  `version`) produce `MISSING_FIELD` error findings and
  `StatusMissingFields`; absent optional v2 fields apply and explain table
  defaults (`mac_algorithm=HMAC-SHA256`); unmarked files are the normal
  legacy case.
- **Version rollback write** — a v2 document with renamed suffix fields and
  `mac_algorithm` is planned to v1: keys map back to
  `unencrypted_suffix`/`encrypted_suffix`, the marker is omitted,
  `mac_algorithm` is dropped with a default explanation, and the result
  reloads through the legacy path. A `key_groups[].quorum` extension blocks
  the downgrade unless `AllowLossyDowngrade` is set, in which case it is
  removed and recorded.
- **Mixed-version directory** — `InspectDirectory` classifies v1, v2,
  unknown, flattened (`sops_metadata_version`) and INI `[sops]` files
  together, aggregates counts by version/status, renders one table row per
  file and collects gate errors; non-SOPS files are reported as parse
  findings rather than crashing the scan.

## Performance budget

`TestBatchDetect10kFilesUnder300ms` builds 10,000 representative SOPS
documents (mixed v1/v2/unknown and YAML/JSON/flattened layouts, padded to
realistic sizes), warms up, times `BatchDetect` and asserts the total is below
`300ms`. On the reference development machine the measured time is about
`9ms` for 10,000 documents (~0.9µs/file); `BenchmarkBatchDetect10k` and
`BenchmarkDetectVersionSingle` are included. The detector is allocation-light
and does not parse or decrypt the document.

## Testing

```sh
go test ./metacompat/... ./stores/... ./cmd/sops/subcommand/metacompat/...
go test ./metacompat/ -run TestBatchDetect10kFilesUnder300ms -v
go test ./metacompat/ -race
```
