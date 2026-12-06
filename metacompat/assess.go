package metacompat

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// FormatHint selects the physical layout used to extract the metadata map.
type FormatHint int

const (
	// FormatAuto detects the layout from content and file path.
	FormatAuto FormatHint = iota
	// FormatYAML is the nested "sops:" mapping layout.
	FormatYAML
	// FormatJSON is the nested "sops" object layout.
	FormatJSON
	// FormatFlattened is the dotenv/INI flattened layout with sops_ keys or
	// an INI "[sops]" section.
	FormatFlattened
)

// AssessOptions configures a document assessment.
type AssessOptions struct {
	// Format forces the extraction layout; zero means auto-detect.
	Format FormatHint
	// Target, when non-zero, additionally computes a write plan against
	// this format version (typically FormatV1 for downgrade).
	Target FormatVersion
	// AllowLossyDowngrade permits dropping blocking v2 extensions.
	AllowLossyDowngrade bool
	// Table overrides the default mapping table.
	Table *SchemaTable
}

func (o AssessOptions) table() *SchemaTable {
	if o.Table != nil {
		return o.Table
	}
	return MustDefaultTable()
}

// AssessDocument identifies the version of a raw SOPS file and builds the
// full file -> version -> field mapping -> compatibility report.
func AssessDocument(path string, data []byte, opts AssessOptions) (*FileReport, error) {
	table := opts.table()
	det := DetectVersion(data)
	hint := opts.Format
	if hint == FormatAuto {
		hint = DetectFormat(path, data)
	}
	meta, extractErr := ExtractMetadataMap(data, hint)
	report := &FileReport{
		Path:             path,
		Format:           hint,
		Detection:        det,
		EffectiveVersion: effectiveVersion(det),
		ReadOK:           true,
	}
	if extractErr != nil {
		report.AddFinding(Finding{
			Code:     "METADATA_PARSE_ERROR",
			Severity: SeverityError,
			Field:    "sops",
			Message:  fmt.Sprintf("could not extract metadata mapping: %v", extractErr),
		})
	}
	buildRowsAndFindings(report, meta, table, opts)
	if opts.Target != 0 {
		plan, err := PlanWrite(meta, opts.Target, WriteOptions{
			AllowLossyDowngrade: opts.AllowLossyDowngrade,
			ApplyDefaults:       true,
			Table:               table,
		})
		if plan != nil {
			report.WritePlan = plan
			attachPlanFindings(report, plan, err)
		}
	}
	finalizeStatus(report, opts)
	report.ReadOK = report.VersionGateError() == nil && !report.HasErrors()
	return report, nil
}

// AssessMetadataMap builds a report from a metadata block that was already
// decoded into a generic map (the integration entry point used by the stores
// layer after its own format-specific parsing).
func AssessMetadataMap(path string, meta map[string]any, opts AssessOptions) (*FileReport, error) {
	table := opts.table()
	det := DetectionFromMap(meta)
	report := &FileReport{
		Path:             path,
		Format:           FormatYAML,
		Detection:        det,
		EffectiveVersion: effectiveVersion(det),
		ReadOK:           true,
	}
	buildRowsAndFindings(report, meta, table, opts)
	if opts.Target != 0 {
		plan, err := PlanWrite(meta, opts.Target, WriteOptions{
			AllowLossyDowngrade: opts.AllowLossyDowngrade,
			ApplyDefaults:       true,
			Table:               table,
		})
		if plan != nil {
			report.WritePlan = plan
			attachPlanFindings(report, plan, err)
		}
	}
	finalizeStatus(report, opts)
	report.ReadOK = report.VersionGateError() == nil && !report.HasErrors()
	return report, nil
}

// attachPlanFindings merges the write plan's explicit explanations into the
// report: downgrade/upgrade drops are always reported; blocking findings are
// reported when the gate rejected the plan.
func attachPlanFindings(report *FileReport, plan *WritePlan, planErr error) {
	if plan == nil {
		return
	}
	for _, f := range plan.Dropped {
		report.AddFinding(f)
	}
	if planErr != nil {
		for _, f := range plan.Blocking {
			report.AddFinding(f)
		}
	}
}

func effectiveVersion(det Detection) FormatVersion {
	if !det.Found {
		return FormatV1
	}
	if det.Known {
		return det.Version
	}
	return FormatUnknown
}

// AssessPath reads a file from disk and assesses it.
func AssessPath(path string, opts AssessOptions) (*FileReport, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("metacompat: read %s: %w", path, err)
	}
	return AssessDocument(path, data, opts)
}

// DetectFormat guesses the physical metadata layout from the path extension
// and leading content.
func DetectFormat(path string, data []byte) FormatHint {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".json":
		return FormatJSON
	case ".env", ".ini", ".cfg", ".conf":
		return FormatFlattened
	case ".yaml", ".yml":
		return FormatYAML
	}
	trimmed := bytes.TrimLeft(data, " \t\r\n\xef\xbb\xbf")
	if len(trimmed) > 0 && trimmed[0] == '{' {
		return FormatJSON
	}
	if bytes.Contains(data, []byte("sops_metadata_version")) || hasIniSopsSection(data) {
		return FormatFlattened
	}
	return FormatYAML
}

func hasIniSopsSection(data []byte) bool {
	for _, line := range bytes.Split(data, []byte("\n")) {
		t := bytes.TrimSpace(line)
		if isIniSection(t, "sops") {
			return true
		}
	}
	return false
}

// ExtractMetadataMap decodes the metadata mapping from raw file bytes for the
// given layout. The returned map is the contents of the "sops" block for
// YAML/JSON and the flattened metadata keys (with the sops_ prefix / INI
// section removed) for flattened layouts.
func ExtractMetadataMap(data []byte, hint FormatHint) (map[string]any, error) {
	switch hint {
	case FormatJSON:
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			return nil, err
		}
		return sopsBlock(doc)
	case FormatFlattened:
		return extractFlattenedMetadata(data), nil
	case FormatYAML, FormatAuto:
		fallthrough
	default:
		dec := yaml.NewDecoder(bytes.NewReader(data))
		for {
			var doc any
			if err := dec.Decode(&doc); err != nil {
				if err.Error() == "EOF" {
					break
				}
				return nil, err
			}
			if m, ok := doc.(map[string]any); ok {
				if meta, err := sopsBlock(m); err == nil {
					return meta, nil
				}
			}
		}
		return nil, fmt.Errorf("no sops metadata block found")
	}
}

func sopsBlock(doc map[string]any) (map[string]any, error) {
	raw, ok := doc["sops"]
	if !ok {
		return nil, fmt.Errorf("sops key not found")
	}
	meta, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("sops value is not a mapping")
	}
	return meta, nil
}

// extractFlattenedMetadata handles dotenv-style "sops_key=value" lines and
// INI "[sops]" section lines.
func extractFlattenedMetadata(data []byte) map[string]any {
	meta := make(map[string]any)
	inSopsSection := false
	for _, rawLine := range bytes.Split(data, []byte("\n")) {
		line := bytes.TrimSpace(rawLine)
		if len(line) == 0 || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			inSopsSection = isIniSection(line, "sops")
			continue
		}
		key, val, ok := splitKeyValue(line)
		if !ok {
			continue
		}
		if strings.HasPrefix(key, "sops_") {
			key = strings.TrimPrefix(key, "sops_")
		} else if !inSopsSection {
			continue
		}
		meta[key] = parseFlatScalar(val)
	}
	return meta
}

func splitKeyValue(line []byte) (string, string, bool) {
	for i, b := range line {
		if b == '=' || b == ':' {
			key := strings.TrimSpace(string(line[:i]))
			val := strings.TrimSpace(string(line[i+1:]))
			if key == "" {
				return "", "", false
			}
			return key, unquoteFlat(val), true
		}
	}
	return "", "", false
}

func unquoteFlat(s string) string {
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func parseFlatScalar(s string) any {
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		return n
	}
	return s
}

// DetectionFromMap derives a Detection from a decoded metadata map, handling
// the numeric types produced by YAML/JSON decoders.
func DetectionFromMap(meta map[string]any) Detection {
	raw, present := meta["metadata_version"]
	if !present {
		return Detection{Version: FormatV1, Known: true, Source: MarkerAbsent}
	}
	mv := markerValueFromAny(raw)
	det := buildDetection(mv, MarkerGeneric, -1)
	det.Found = true
	return det
}

func markerValueFromAny(raw any) MarkerValue {
	switch v := raw.(type) {
	case int:
		return MarkerValue{Raw: fmt.Sprintf("%d", v), Declared: v, Numeric: true}
	case int8:
		return MarkerValue{Raw: fmt.Sprintf("%d", v), Declared: int(v), Numeric: true}
	case int16:
		return MarkerValue{Raw: fmt.Sprintf("%d", v), Declared: int(v), Numeric: true}
	case int32:
		return MarkerValue{Raw: fmt.Sprintf("%d", v), Declared: int(v), Numeric: true}
	case int64:
		return MarkerValue{Raw: fmt.Sprintf("%d", v), Declared: int(v), Numeric: true}
	case uint:
		return MarkerValue{Raw: fmt.Sprintf("%d", v), Declared: int(v), Numeric: true}
	case uint64:
		return MarkerValue{Raw: fmt.Sprintf("%d", v), Declared: int(v), Numeric: true}
	case float64:
		if v == float64(int(v)) {
			n := int(v)
			return MarkerValue{Raw: fmt.Sprintf("%d", n), Declared: n, Numeric: true}
		}
		return MarkerValue{Raw: fmt.Sprintf("%v", v)}
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return MarkerValue{Raw: v.String(), Declared: int(n), Numeric: true}
		}
		return MarkerValue{Raw: v.String()}
	case string:
		mv, _ := parseMarkerScalar([]byte(v))
		return mv
	default:
		return MarkerValue{Raw: fmt.Sprintf("%v", raw)}
	}
}

// buildRowsAndFindings walks the table against the metadata map and fills
// the per-file mapping rows and explicit findings.
func buildRowsAndFindings(report *FileReport, meta map[string]any, table *SchemaTable, opts AssessOptions) {
	eff := report.EffectiveVersion
	handledWire := make(map[string]bool)

	for _, f := range table.Fields() {
		if f.Canonical == "key_groups[].quorum" {
			buildQuorumRow(report, meta, f, opts)
			continue
		}
		row := FieldRow{Canonical: f.Canonical}

		srcKey, present := findPresentWireKey(meta, f, eff)
		row.Present = present
		if present {
			row.WireKey = srcKey
			handledWire[srcKey] = true
			if isRename(f) {
				v1Name := f.WireNames[FormatV1]
				v2Name := f.WireNames[FormatV2]
				switch srcKey {
				case v2Name:
					row.Mapping = fmt.Sprintf("%s → %s (v2 name maps to v1 canonical)", srcKey, v1Name)
				case v1Name:
					row.Mapping = fmt.Sprintf("%s (v1 canonical; v2 name %s)", srcKey, v2Name)
				default:
					row.Mapping = fmt.Sprintf("%s → %s", srcKey, canonicalName(f))
				}
			} else if srcKey != f.Canonical {
				row.Mapping = fmt.Sprintf("%s (%s wire name)", srcKey, f.Canonical)
			}
			row.Compat = compatibilityCell(f, eff, opts.Target)

			if f.Canonical == "metadata_version" {
				report.AddFinding(Finding{
					Code:     CodeVersionMarker,
					Severity: SeverityInfo,
					Field:    "metadata_version",
					Message:  fmt.Sprintf("metadata format marker declares %s", report.Detection.Version.String()),
				})
			}
			if isRename(f) && srcKey != canonicalName(f) {
				report.AddFinding(Finding{
					Code:     CodeRenamedField,
					Severity: SeverityInfo,
					Field:    f.Canonical,
					Message: fmt.Sprintf("metadata field renamed across formats: v2 wire key %q maps to v1 wire key %q "+
						"(canonical identity %q); the read gate accepts both and the write gate emits the target-version name",
						srcKey, f.WireName(FormatV1), f.Canonical),
				})
			}
		} else {
			row.Compat = "absent"
			if f.Required && (eff == f.Since || eff.Known()) {
				report.AddFinding(Finding{
					Code:       CodeMissingField,
					Severity:   SeverityError,
					Field:      f.Canonical,
					Message:    fmt.Sprintf("required metadata field %q is missing from the %s document", f.Canonical, eff.String()),
					Resolution: "restore the field from a known-good copy or re-save the file with a SOPS build that regenerates metadata",
				})
			} else if f.Default != "" && f.Since != FormatUnknown && eff >= f.Since {
				report.AddFinding(Finding{
					Code:     CodeMissingField,
					Severity: SeverityInfo,
					Field:    f.Canonical,
					Message:  fmt.Sprintf("optional field %q absent; writer default %q applies", f.Canonical, f.Default),
				})
			}
		}
		report.Rows = append(report.Rows, row)
	}

	// Unknown top-level metadata keys are surfaced explicitly rather than
	// silently ignored.
	for key := range meta {
		if handledWire[key] {
			continue
		}
		if _, ok := table.ResolveWireKey(key); ok {
			continue
		}
		report.AddFinding(Finding{
			Code:     CodeUnknownField,
			Severity: SeverityWarning,
			Field:    key,
			Message: fmt.Sprintf("metadata field %q is not described by the version mapping table; "+
				"the compatibility layer preserves it as-is, but an older SOPS build may ignore or drop it on re-save", key),
			Resolution: "check whether the field belongs to a newer metadata format and upgrade this tool or keep the file at its native version",
		})
	}

	// Version-specific gate findings.
	if report.Detection.Found && !report.Detection.Known {
		report.AddFinding(Finding{
			Code:     CodeUnknownVersion,
			Severity: SeverityError,
			Field:    "metadata_version",
			Message: fmt.Sprintf("declared metadata format %q (numeric v%d) is outside the supported range %s",
				report.Detection.Raw, report.Detection.Declared, knownVersionsString()),
			Resolution: "open the file with a SOPS build supporting that format and re-save to v1 via the downgrade planner",
		})
		if report.Detection.Raw != "" && !markerValueLooksNumeric(report.Detection.Raw) {
			report.AddFinding(Finding{
				Code:     CodeMalformedVersion,
				Severity: SeverityError,
				Field:    "metadata_version",
				Message:  fmt.Sprintf("metadata_version value %q is not a supported integer version", report.Detection.Raw),
			})
		}
	} else if !report.Detection.Found {
		report.AddFinding(Finding{
			Code:     CodeMissingVersionMarker,
			Severity: SeverityInfo,
			Field:    "metadata_version",
			Message:  "no metadata_version marker; classified as legacy format v1 (all pre-upgrade SOPS files)",
		})
	}
}

func markerValueLooksNumeric(raw string) bool {
	_, err := parseIntLoose(raw)
	return err == nil
}

func parseIntLoose(s string) (int, error) {
	var n int
	_, err := fmt.Sscanf(strings.TrimSpace(s), "%d", &n)
	return n, err
}

func knownVersionsString() string {
	parts := make([]string, 0, len(KnownVersions()))
	for _, v := range KnownVersions() {
		parts = append(parts, v.String())
	}
	return strings.Join(parts, ", ")
}

func canonicalName(f FieldMapping) string {
	if f.Canonical == "unencrypted_suffix" {
		return f.WireName(FormatV1)
	}
	if f.Canonical == "encrypted_suffix" {
		return f.WireName(FormatV1)
	}
	return f.Canonical
}

func isRename(f FieldMapping) bool {
	return f.WireNames[FormatV1] != "" && f.WireNames[FormatV2] != "" &&
		f.WireNames[FormatV1] != f.WireNames[FormatV2]
}

// findPresentWireKey returns the wire key actually present in meta for f,
// preferring the name of the detected version and then any mapped alias.
func findPresentWireKey(meta map[string]any, f FieldMapping, eff FormatVersion) (string, bool) {
	candidates := []string{}
	if name := f.WireNames[eff]; name != "" {
		candidates = append(candidates, name)
	}
	for _, v := range KnownVersions() {
		if name := f.WireNames[v]; name != "" {
			candidates = append(candidates, name)
		}
	}
	candidates = append(candidates, f.ReadAliases...)
	candidates = append(candidates, f.Canonical)
	seen := map[string]bool{}
	for _, key := range candidates {
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		if _, ok := meta[key]; ok {
			return key, true
		}
	}
	return "", false
}

func compatibilityCell(f FieldMapping, eff, target FormatVersion) string {
	if target != 0 && target < f.Since {
		return fmt.Sprintf("write %s: %s", target.String(), f.Downgrade)
	}
	if eff == FormatV1 && f.Since == FormatV2 {
		return "v2-only field; absent in v1"
	}
	if isRename(f) {
		return fmt.Sprintf("renamed across versions; %s", f.Downgrade)
	}
	return fmt.Sprintf("compatible (%s)", f.Downgrade)
}

func buildQuorumRow(report *FileReport, meta map[string]any, f FieldMapping, opts AssessOptions) {
	groups, ok := meta["key_groups"].([]any)
	if !ok {
		report.Rows = append(report.Rows, FieldRow{Canonical: f.Canonical, Present: false, Compat: "absent"})
		return
	}
	found := false
	for _, g := range groups {
		gm, ok := g.(map[string]any)
		if !ok {
			continue
		}
		if _, ok := gm["quorum"]; ok {
			found = true
			break
		}
	}
	row := FieldRow{
		Canonical: f.Canonical,
		WireKey:   "key_groups[].quorum",
		Present:   found,
		Mapping:   "key_groups[].quorum (v2 extension)",
		Compat:    "blocks downgrade to v1 unless explicitly dropped",
	}
	report.Rows = append(report.Rows, row)
	if found && opts.Target == 0 {
		report.AddFinding(Finding{
			Code:       CodeBlockingField,
			Severity:   SeverityWarning,
			Field:      f.Canonical,
			Message:    f.Incompatible,
			Resolution: f.Resolution,
		})
	}
}

func finalizeStatus(report *FileReport, opts AssessOptions) {
	switch {
	case report.Detection.Found && !report.Detection.Known:
		report.Status = StatusUnknownVersion
	case opts.Target == FormatV1 && report.WritePlan != nil && len(report.WritePlan.Blocking) > 0 && !opts.AllowLossyDowngrade:
		report.Status = StatusIncompatible
	case report.HasErrors():
		report.Status = StatusMissingFields
	case report.EffectiveVersion == FormatV2:
		if opts.Target == FormatV1 && report.WritePlan != nil && len(report.WritePlan.Dropped) > 0 {
			report.Status = StatusDowngradable
		} else if opts.Target == FormatV1 {
			report.Status = StatusDowngradable
		} else {
			report.Status = StatusReadable
		}
	default:
		report.Status = StatusLegacy
	}
}
