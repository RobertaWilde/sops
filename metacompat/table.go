package metacompat

import (
	"fmt"
	"sort"
	"strings"
)

// FieldKind describes the value shape of a mapped metadata field.
type FieldKind string

const (
	KindScalar FieldKind = "scalar"
	KindString FieldKind = "string"
	KindInt    FieldKind = "int"
	KindBool   FieldKind = "bool"
	KindList   FieldKind = "list"
	KindMap    FieldKind = "mapping"
)

// DowngradeBehavior describes what the write gate does with a field when the
// target metadata format is older than the field's native version.
type DowngradeBehavior int

const (
	// DowngradeMap renames/coerces the field to the target version's wire
	// name (for example unencrypted_path_suffix -> unencrypted_suffix).
	DowngradeMap DowngradeBehavior = iota
	// DowngradeKeep keeps the same wire name and value in the target format.
	DowngradeKeep
	// DowngradeDefault omits the field because the older format has a fixed
	// built-in default with equivalent semantics (for example mac_algorithm
	// defaults to HMAC-SHA256 in v1).
	DowngradeDefault
	// DowngradeDrop omits the field and records an explicit, non-fatal
	// explanation (metadata-only information loss).
	DowngradeDrop
	// DowngradeBlock marks the field as semantically incompatible: the write
	// gate refuses unless lossy downgrade is explicitly requested.
	DowngradeBlock
)

// String renders the behavior for reports and the documentation table.
func (b DowngradeBehavior) String() string {
	switch b {
	case DowngradeMap:
		return "rename/map"
	case DowngradeKeep:
		return "keep"
	case DowngradeDefault:
		return "drop-with-default"
	case DowngradeDrop:
		return "drop"
	case DowngradeBlock:
		return "block"
	default:
		return "unknown"
	}
}

// FieldMapping is one row of the metadata field-mapping table. Each row maps
// a canonical field to its wire name in every supported format version and
// declares its compatibility behavior.
type FieldMapping struct {
	// Canonical is the stable internal field identity used by reports.
	Canonical string
	// Label is the human-readable field name shown in reports/docs.
	Label string
	// Kind is the value shape.
	Kind FieldKind
	// WireNames maps a format version number to the on-disk key used in that
	// version. An empty string means the field is not serialized in that
	// version.
	WireNames map[FormatVersion]string
	// ReadAliases are additional wire keys accepted on read (legacy or
	// provisional names), beyond the per-version WireNames.
	ReadAliases []string
	// Since is the first format version that natively contains the field.
	Since FormatVersion
	// Required marks fields that every valid document of Since must carry.
	Required bool
	// Default is applied when an optional field is missing while writing the
	// version that owns it. Empty means no default.
	Default string
	// Downgrade is the compatibility action when writing an older version.
	Downgrade DowngradeBehavior
	// Incompatible explains why a DowngradeBlock/DowngradeDrop field cannot
	// be represented in the target version.
	Incompatible string
	// Resolution tells the operator how to resolve the incompatibility.
	Resolution string
	// Notes is free-form documentation shown in the generated table.
	Notes string
}

// WireName returns the on-disk key for v, falling back through the field's
// Since version and then the canonical name.
func (f FieldMapping) WireName(v FormatVersion) string {
	if name, ok := f.WireNames[v]; ok && name != "" {
		return name
	}
	if f.Since != FormatUnknown {
		if name, ok := f.WireNames[f.Since]; ok && name != "" {
			return name
		}
	}
	return f.Canonical
}

// AllWireNames returns every wire key (including aliases) that may identify
// this field in a document.
func (f FieldMapping) AllWireNames() []string {
	seen := make(map[string]struct{})
	var names []string
	add := func(name string) {
		if name == "" {
			return
		}
		if _, ok := seen[name]; ok {
			return
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	for _, name := range f.WireNames {
		add(name)
	}
	for _, alias := range f.ReadAliases {
		add(alias)
	}
	add(f.Canonical)
	return names
}

// SchemaTable is the ordered field-mapping registry. It is the structural
// "metadata version -> field mapping -> compatibility" table consulted by
// the read and write gates.
type SchemaTable struct {
	fields      []FieldMapping
	byCanonical map[string]FieldMapping
}

// NewSchemaTable builds a table from the given mappings, rejecting duplicate
// canonical identities.
func NewSchemaTable(fields []FieldMapping) (*SchemaTable, error) {
	t := &SchemaTable{byCanonical: make(map[string]FieldMapping, len(fields))}
	for _, f := range fields {
		if f.Canonical == "" {
			return nil, fmt.Errorf("metacompat: field mapping with empty canonical name")
		}
		if _, exists := t.byCanonical[f.Canonical]; exists {
			return nil, fmt.Errorf("metacompat: duplicate field mapping %q", f.Canonical)
		}
		t.fields = append(t.fields, f)
		t.byCanonical[f.Canonical] = f
	}
	return t, nil
}

// MustDefaultTable returns the built-in SOPS metadata mapping table. It
// panics if the table definition is invalid; the definition is compile-time
// static, so this is safe.
func MustDefaultTable() *SchemaTable {
	t, err := NewSchemaTable(DefaultFieldMappings())
	if err != nil {
		panic(err)
	}
	return t
}

// Fields returns the table rows in declaration order.
func (t *SchemaTable) Fields() []FieldMapping {
	out := make([]FieldMapping, len(t.fields))
	copy(out, t.fields)
	return out
}

// Field returns the mapping for a canonical field and true when present.
func (t *SchemaTable) Field(canonical string) (FieldMapping, bool) {
	f, ok := t.byCanonical[canonical]
	return f, ok
}

// ResolveWireKey maps a wire key found in a document to its canonical field.
// It returns the canonical name and the mapping. Unknown keys return false.
func (t *SchemaTable) ResolveWireKey(wireKey string) (FieldMapping, bool) {
	for _, f := range t.fields {
		for _, name := range f.AllWireNames() {
			if name == wireKey {
				return f, true
			}
		}
	}
	return FieldMapping{}, false
}

// DefaultFieldMappings defines the SOPS metadata schema evolution between
// format v1 (the historical schema, no marker) and format v2 (the upgraded
// schema). The order is the order used in reports and documentation.
func DefaultFieldMappings() []FieldMapping {
	v1 := FormatV1
	v2 := FormatV2
	return []FieldMapping{
		{
			Canonical: "metadata_version",
			Label:     "Metadata format version marker",
			Kind:      KindInt,
			// v1 files are identified by the ABSENCE of the marker; the
			// downgrade writer omits it. An explicit "metadata_version: 1"
			// is still accepted on read (the canonical name resolves it).
			WireNames: map[FormatVersion]string{v1: "", v2: "metadata_version"},
			Since:     v2,
			Downgrade: DowngradeMap,
			Notes:     "Absent in every legacy file; absence is interpreted as v1. Downgrade output omits the marker so pre-upgrade tools classify the file as legacy v1; an explicit metadata_version: 1 is accepted on read.",
		},
		{
			Canonical: "version",
			Label:     "SOPS tool version",
			Kind:      KindString,
			WireNames: map[FormatVersion]string{v1: "version", v2: "version"},
			Since:     v1,
			Required:  true,
			Downgrade: DowngradeKeep,
			Notes:     "Records the SOPS release that wrote the file; unrelated to metadata_format_version.",
		},
		{
			Canonical: "lastmodified",
			Label:     "Last modified timestamp",
			Kind:      KindString,
			WireNames: map[FormatVersion]string{v1: "lastmodified", v2: "lastmodified"},
			Since:     v1,
			Required:  true,
			Downgrade: DowngradeKeep,
		},
		{
			Canonical: "mac",
			Label:     "Message authentication code",
			Kind:      KindString,
			WireNames: map[FormatVersion]string{v1: "mac", v2: "mac"},
			Since:     v1,
			Required:  true,
			Downgrade: DowngradeKeep,
		},
		{
			Canonical: "shamir_threshold",
			Label:     "Global Shamir threshold",
			Kind:      KindInt,
			WireNames: map[FormatVersion]string{v1: "shamir_threshold", v2: "shamir_threshold"},
			Since:     v1,
			Downgrade: DowngradeKeep,
		},
		{
			Canonical: "key_groups",
			Label:     "Master key groups",
			Kind:      KindList,
			WireNames: map[FormatVersion]string{v1: "key_groups", v2: "key_groups"},
			Since:     v1,
			Downgrade: DowngradeKeep,
			Notes:     "Each group may contain pgp/kms/gcp_kms/hckms/azure_kv/hc_vault/age key lists.",
		},
		{
			Canonical: "key_groups[].quorum",
			Label:     "Per-key-group quorum (v2 extension)",
			Kind:      KindInt,
			WireNames: map[FormatVersion]string{v1: "", v2: "quorum"},
			Since:     v2,
			Downgrade: DowngradeBlock,
			Incompatible: "v1 only supports the global shamir_threshold and has no per-group quorum; " +
				"dropping quorum can change which key groups are required for recovery.",
			Resolution: "Set the global shamir_threshold to the intended recovery count, normalize the " +
				"quorum away deliberately with AllowLossyDowngrade, or keep the file at format v2.",
		},
		{
			Canonical: "pgp",
			Label:     "PGP keys (single-group shorthand)",
			Kind:      KindList,
			WireNames: map[FormatVersion]string{v1: "pgp", v2: "pgp"},
			Since:     v1,
			Downgrade: DowngradeKeep,
		},
		{
			Canonical: "kms",
			Label:     "AWS KMS keys (single-group shorthand)",
			Kind:      KindList,
			WireNames: map[FormatVersion]string{v1: "kms", v2: "kms"},
			Since:     v1,
			Downgrade: DowngradeKeep,
		},
		{
			Canonical: "gcp_kms",
			Label:     "GCP KMS keys (single-group shorthand)",
			Kind:      KindList,
			WireNames: map[FormatVersion]string{v1: "gcp_kms", v2: "gcp_kms"},
			Since:     v1,
			Downgrade: DowngradeKeep,
		},
		{
			Canonical: "hckms",
			Label:     "Huawei Cloud KMS keys",
			Kind:      KindList,
			WireNames: map[FormatVersion]string{v1: "hckms", v2: "hckms"},
			Since:     v1,
			Downgrade: DowngradeKeep,
		},
		{
			Canonical: "azure_kv",
			Label:     "Azure Key Vault keys",
			Kind:      KindList,
			WireNames: map[FormatVersion]string{v1: "azure_kv", v2: "azure_kv"},
			Since:     v1,
			Downgrade: DowngradeKeep,
		},
		{
			Canonical: "hc_vault",
			Label:     "HashiCorp Vault keys",
			Kind:      KindList,
			WireNames: map[FormatVersion]string{v1: "hc_vault", v2: "hc_vault"},
			Since:     v1,
			Downgrade: DowngradeKeep,
		},
		{
			Canonical: "age",
			Label:     "age recipients",
			Kind:      KindList,
			WireNames: map[FormatVersion]string{v1: "age", v2: "age"},
			Since:     v1,
			Downgrade: DowngradeKeep,
		},
		{
			Canonical:   "unencrypted_suffix",
			Label:       "Unencrypted path suffix",
			Kind:        KindString,
			WireNames:   map[FormatVersion]string{v1: "unencrypted_suffix", v2: "unencrypted_path_suffix"},
			Since:       v1,
			ReadAliases: []string{"unencrypted_path_suffix"},
			Downgrade:   DowngradeMap,
			Notes:       "Renamed in v2 to the path-oriented name; both names are accepted on read.",
		},
		{
			Canonical:   "encrypted_suffix",
			Label:       "Encrypted path suffix",
			Kind:        KindString,
			WireNames:   map[FormatVersion]string{v1: "encrypted_suffix", v2: "encrypted_path_suffix"},
			Since:       v1,
			ReadAliases: []string{"encrypted_path_suffix"},
			Downgrade:   DowngradeMap,
			Notes:       "Renamed in v2 to the path-oriented name; both names are accepted on read.",
		},
		{
			Canonical: "unencrypted_regex",
			Label:     "Unencrypted key regex",
			Kind:      KindString,
			WireNames: map[FormatVersion]string{v1: "unencrypted_regex", v2: "unencrypted_regex"},
			Since:     v1,
			Downgrade: DowngradeKeep,
		},
		{
			Canonical: "encrypted_regex",
			Label:     "Encrypted key regex",
			Kind:      KindString,
			WireNames: map[FormatVersion]string{v1: "encrypted_regex", v2: "encrypted_regex"},
			Since:     v1,
			Downgrade: DowngradeKeep,
		},
		{
			Canonical: "unencrypted_comment_regex",
			Label:     "Unencrypted comment regex",
			Kind:      KindString,
			WireNames: map[FormatVersion]string{v1: "unencrypted_comment_regex", v2: "unencrypted_comment_regex"},
			Since:     v1,
			Downgrade: DowngradeKeep,
		},
		{
			Canonical: "encrypted_comment_regex",
			Label:     "Encrypted comment regex",
			Kind:      KindString,
			WireNames: map[FormatVersion]string{v1: "encrypted_comment_regex", v2: "encrypted_comment_regex"},
			Since:     v1,
			Downgrade: DowngradeKeep,
		},
		{
			Canonical: "mac_only_encrypted",
			Label:     "MAC-only encryption flag",
			Kind:      KindBool,
			WireNames: map[FormatVersion]string{v1: "mac_only_encrypted", v2: "mac_only_encrypted"},
			Since:     v1,
			Downgrade: DowngradeKeep,
		},
		{
			Canonical:    "mac_algorithm",
			Label:        "MAC algorithm selector (v2 extension)",
			Kind:         KindString,
			WireNames:    map[FormatVersion]string{v1: "", v2: "mac_algorithm"},
			Since:        v2,
			Default:      "HMAC-SHA256",
			Downgrade:    DowngradeDefault,
			Incompatible: "v1 metadata has no algorithm selector and the v1 cipher always computes HMAC-SHA256.",
			Resolution:   "Dropping the field is safe: v1 readers use HMAC-SHA256, which matches the v2 default.",
		},
	}
}

// MarkdownTable renders the field-mapping table as a Markdown document.
func (t *SchemaTable) MarkdownTable() string {
	var b strings.Builder
	b.WriteString("| Canonical field | Wire key in v1 | Wire key in v2 | Since | Downgrade to v1 | Compatibility note |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
	for _, f := range t.Fields() {
		v1Name := f.WireName(FormatV1)
		if f.WireNames[FormatV1] == "" {
			v1Name = "— (absent)"
		}
		v2Name := f.WireName(FormatV2)
		if f.WireNames[FormatV2] == "" {
			v2Name = "— (absent)"
		}
		note := f.Notes
		if f.Downgrade == DowngradeBlock && f.Incompatible != "" {
			note = f.Incompatible
		} else if f.Downgrade == DowngradeDefault && f.Incompatible != "" {
			note = f.Incompatible
		}
		b.WriteString(fmt.Sprintf("| `%s` | `%s` | `%s` | %s | %s | %s |\n",
			f.Canonical, v1Name, v2Name, f.Since, f.Downgrade, escapeMarkdownCell(note)))
	}
	return b.String()
}

func escapeMarkdownCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

// VersionSummary returns a stable sorted list of known versions for reports.
func KnownVersions() []FormatVersion {
	return []FormatVersion{FormatV1, FormatV2}
}

// SortedVersionCounts is a small helper for deterministic summaries.
func SortedVersionCounts(counts map[FormatVersion]int) []struct {
	Version FormatVersion
	Count   int
} {
	out := make([]struct {
		Version FormatVersion
		Count   int
	}, 0, len(counts))
	for v, n := range counts {
		out = append(out, struct {
			Version FormatVersion
			Count   int
		}{v, n})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out
}
