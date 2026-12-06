// Package metacompat implements metadata format version identification and
// bidirectional compatibility for SOPS files.
//
// The package is organized around a single field-mapping table (see
// SchemaTable) that is consulted before every read and write decision.
// For every inspected file it produces a row of the form
//
//	file -> metadata format version -> field mapping -> compatibility verdict
//
// The version detector in this file is intentionally allocation-light and
// dependency-free: it scans raw file bytes in a single pass and is the entry
// point used by the 10,000-file / 300ms performance budget.
package metacompat

import (
	"bytes"
	"strconv"
	"strings"
)

// FormatVersion is the on-disk metadata SCHEMA version. It is independent of
// the SOPS tool version stored in the legacy "version" metadata field
// (for example "3.11.0").
type FormatVersion int

const (
	// FormatUnknown is reported when a file declares a metadata version that
	// this build does not know, or when the marker is present but cannot be
	// parsed as a version number.
	FormatUnknown FormatVersion = -1

	// FormatV1 is the historical SOPS metadata schema used by all files
	// written before the metadata format upgrade. V1 files carry no
	// "metadata_version" marker (an explicit "metadata_version: 1" is also
	// accepted).
	FormatV1 FormatVersion = 1

	// FormatV2 is the upgraded metadata schema. It adds the
	// "metadata_version" marker, the "mac_algorithm" selector, renamed
	// path-suffix fields ("unencrypted_path_suffix",
	// "encrypted_path_suffix") and per-key-group "quorum" extensions.
	FormatV2 FormatVersion = 2
)

// MaxKnownVersion is the highest metadata format version this build can read
// and write natively.
const MaxKnownVersion = FormatV2

// Known reports whether v is a format version understood by this build.
func (v FormatVersion) Known() bool {
	return v >= FormatV1 && v <= MaxKnownVersion
}

// String returns the canonical human-readable name of the version.
func (v FormatVersion) String() string {
	switch v {
	case FormatV1:
		return "v1"
	case FormatV2:
		return "v2"
	case FormatUnknown:
		return "unknown"
	default:
		return "v" + strconv.Itoa(int(v))
	}
}

// MarkerSource describes where the version marker was found in the bytes.
type MarkerSource int

const (
	// MarkerAbsent means no marker was found; the file is treated as V1.
	MarkerAbsent MarkerSource = iota
	// MarkerNestedYAML is a "metadata_version" key nested inside a YAML "sops"
	// mapping.
	MarkerNestedYAML
	// MarkerNestedJSON is a "metadata_version" key nested inside a JSON
	// "sops" object.
	MarkerNestedJSON
	// MarkerFlattened is the "sops_metadata_version" key used by the fully
	// flattened (dotenv) metadata layout and by flattened INI keys.
	MarkerFlattened
	// MarkerIniSection is a "metadata_version" key inside an INI "[sops]"
	// section.
	MarkerIniSection
	// MarkerGeneric is a marker found by the format-agnostic fallback scan.
	MarkerGeneric
)

// String returns a stable label for the marker location.
func (s MarkerSource) String() string {
	switch s {
	case MarkerAbsent:
		return "absent"
	case MarkerNestedYAML:
		return "yaml:sops"
	case MarkerNestedJSON:
		return "json:sops"
	case MarkerFlattened:
		return "flattened:sops_"
	case MarkerIniSection:
		return "ini:[sops]"
	default:
		return "generic"
	}
}

// Detection is the result of fast version identification for one file.
type Detection struct {
	// Found is true when a metadata version marker key was present.
	Found bool
	// Raw is the unparsed scalar text of the marker (quotes trimmed).
	Raw string
	// Declared is the numeric value declared by the marker, or 0 when the
	// marker value is not numeric.
	Declared int
	// Version is the effective format version used for mapping decisions.
	// Absent markers resolve to FormatV1; known markers resolve to their
	// version; anything else resolves to FormatUnknown while preserving the
	// declared number in Declared.
	Version FormatVersion
	// Known reports whether Version is a supported format version.
	Known bool
	// Source records the layout in which the marker was found.
	Source MarkerSource
	// Offset is the byte offset of the marker key in the input.
	Offset int
}

// DetectVersion performs a single-pass, allocation-light version scan over
// raw SOPS file bytes. It never parses the whole document and never performs
// cryptographic work, which makes it suitable for bulk version triage.
//
// The scan understands the nested YAML/JSON "sops" metadata block, the INI
// "[sops]" section (whose keys are at column zero) and the fully flattened
// "sops_metadata_version" key. A missing marker is the normal case for every
// legacy file and resolves to FormatV1.
func DetectVersion(data []byte) Detection {
	det := Detection{Version: FormatV1, Known: true, Source: MarkerAbsent}

	inYamlSops := false
	inIniSops := false
	lineStart := 0
	for pos := 0; pos <= len(data); pos++ {
		if pos < len(data) && data[pos] != '\n' {
			continue
		}
		line := data[lineStart:pos]
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		lineOffset := lineStart
		lineStart = pos + 1

		indent := countLeadingSpaces(line)
		trimmed := line[indent:]
		if len(trimmed) == 0 || trimmed[0] == '#' || trimmed[0] == ';' {
			continue
		}

		// INI section headers are column-zero "[name]" lines.
		if indent == 0 && trimmed[0] == '[' {
			inIniSops = isIniSection(trimmed, "sops")
			inYamlSops = false
			continue
		}

		if indent == 0 {
			// Column-zero key/value line.
			if inIniSops {
				if _, rest, ok := matchKey(trimmed, "metadata_version"); ok {
					if val, ok := parseMarkerScalar(rest); ok {
						return buildDetection(val, MarkerIniSection, lineOffset+indexOfKey(trimmed, "metadata_version"))
					}
				}
				continue
			}
			// A column-zero "sops:" mapping opens the YAML metadata block;
			// any other column-zero key closes it.
			if _, rest, ok := matchKey(trimmed, "sops"); ok && isMappingSeparator(rest) {
				inYamlSops = true
				continue
			}
			inYamlSops = false
			// Fully flattened dotenv layout: sops_metadata_version=...
			if _, rest, ok := matchKey(trimmed, "sops_metadata_version"); ok {
				if val, ok := parseMarkerScalar(rest); ok {
					return buildDetection(val, MarkerFlattened, lineOffset+indexOfKey(line, "sops_metadata_version"))
				}
			}
			continue
		}

		// Indented line: inside a YAML "sops:" block or pretty-printed JSON.
		if inYamlSops {
			if _, rest, ok := matchKey(trimmed, "metadata_version"); ok && isMappingSeparator(rest) {
				if val, ok := parseMarkerScalar(rest); ok {
					return buildDetection(val, MarkerNestedYAML, lineOffset+indent+indexOfKey(trimmed, "metadata_version"))
				}
			}
			continue
		}

		// Fallback for pretty-printed JSON where "sops" is indented and the
		// context was not tracked as YAML.
		if _, rest, ok := matchKey(trimmed, "metadata_version"); ok && isMappingSeparator(rest) {
			if val, ok := parseMarkerScalar(rest); ok {
				source := MarkerGeneric
				if bytes.Contains(trimmed, []byte{'"'}) {
					source = MarkerNestedJSON
				}
				return buildDetection(val, source, lineOffset+indent+indexOfKey(trimmed, "metadata_version"))
			}
		}
	}

	// Last-resort token scan for compact (single-line) JSON documents. Only
	// numeric markers are accepted here so that an encrypted user data value
	// under a same-named top-level key can never be misread as a version.
	if d, ok := scanNumericMarkerAnywhere(data); ok {
		return d
	}
	return det
}

// scanNumericMarkerAnywhere searches the raw bytes for a metadata_version
// token followed by a numeric scalar, independent of line layout.
func scanNumericMarkerAnywhere(data []byte) (Detection, bool) {
	key := []byte("metadata_version")
	for idx := 0; ; {
		rel := bytes.Index(data[idx:], key)
		if rel < 0 {
			return Detection{}, false
		}
		off := idx + rel
		idx = off + len(key)
		if off > 0 && isKeyWordChar(data[off-1]) {
			continue
		}
		p := off + len(key)
		if p < len(data) && data[p] == '"' {
			p++
		}
		for p < len(data) && (data[p] == ' ' || data[p] == '\t') {
			p++
		}
		if p >= len(data) || (data[p] != ':' && data[p] != '=') {
			continue
		}
		p++
		for p < len(data) && (data[p] == ' ' || data[p] == '\t') {
			p++
		}
		digitsStart := p
		if p < len(data) && data[p] == '-' {
			p++
		}
		for p < len(data) && data[p] >= '0' && data[p] <= '9' {
			p++
		}
		if p == digitsStart || (p == digitsStart+1 && data[digitsStart] == '-') {
			continue
		}
		raw := string(data[digitsStart:p])
		n, err := strconv.Atoi(raw)
		if err != nil {
			continue
		}
		d := buildDetection(MarkerValue{Raw: raw, Declared: n, Numeric: true}, MarkerNestedJSON, off)
		return d, true
	}
}

// MarkerValue is the parsed scalar of a version marker.
type MarkerValue struct {
	Raw      string
	Declared int
	Numeric  bool
}

func buildDetection(val MarkerValue, source MarkerSource, offset int) Detection {
	det := Detection{
		Found:   true,
		Raw:     val.Raw,
		Source:  source,
		Offset:  offset,
		Version: FormatUnknown,
		Known:   false,
	}
	if val.Numeric {
		det.Declared = val.Declared
		v := FormatVersion(val.Declared)
		// Preserve the declared number so callers can render "v99"; Known
		// distinguishes supported versions from future/unknown ones.
		det.Version = v
		det.Known = v.Known()
	}
	return det
}

// countLeadingSpaces counts space and tab bytes used as indentation.
func countLeadingSpaces(line []byte) int {
	n := 0
	for n < len(line) && (line[n] == ' ' || line[n] == '\t') {
		n++
	}
	return n
}

// indexOfKey returns the index of key in line, or -1.
func indexOfKey(line []byte, key string) int {
	return strings.Index(string(line), key)
}

// isIniSection reports whether line is an INI section header for name,
// case-insensitively, allowing surrounding whitespace.
func isIniSection(line []byte, name string) bool {
	s := strings.TrimSpace(string(line))
	if len(s) == 0 || s[0] != '[' || s[len(s)-1] != ']' {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(s[1:len(s)-1]), name)
}

// matchKey checks whether line starts with the given key (optionally quoted
// with double quotes) followed by optional whitespace. It returns the
// remainder after the key and true on match. A word boundary is required so
// that "sops_metadata_version" is not mistaken for "metadata_version".
func matchKey(line []byte, key string) ([]byte, []byte, bool) {
	s := string(line)
	trimmedLeft := strings.TrimLeft(s, " \t")
	rest := trimmedLeft
	if len(rest) > 0 && rest[0] == '"' {
		if !strings.HasPrefix(rest[1:], key+`"`) {
			return nil, nil, false
		}
		rest = rest[1+len(key)+1:]
	} else {
		if !strings.HasPrefix(rest, key) {
			return nil, nil, false
		}
		after := len(key)
		if after < len(rest) && isKeyWordChar(rest[after]) {
			return nil, nil, false
		}
		rest = rest[after:]
	}
	rest = skipSpaces(rest)
	return line, []byte(rest), true
}

func isKeyWordChar(b byte) bool {
	return b == '_' || b == '-' || ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z') || ('0' <= b && b <= '9')
}

func skipSpaces(s string) string {
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return s[i:]
}

// isMappingSeparator reports whether rest begins with ':' or '=' followed by
// whitespace/end, i.e. the key introduces a value (or nested mapping).
func isMappingSeparator(rest []byte) bool {
	if len(rest) == 0 {
		return false
	}
	if rest[0] != ':' && rest[0] != '=' {
		return false
	}
	if len(rest) == 1 {
		return true
	}
	return rest[1] == ' ' || rest[1] == '\t' || rest[1] == '\r'
}

// parseMarkerScalar extracts and parses the scalar following a marker
// separator. The returned MarkerValue always carries the trimmed raw text;
// Numeric is true only for a bare integer.
func parseMarkerScalar(rest []byte) (MarkerValue, bool) {
	if len(rest) == 0 {
		return MarkerValue{}, false
	}
	if rest[0] == ':' || rest[0] == '=' {
		rest = rest[1:]
	}
	s := strings.TrimSpace(string(rest))
	if s == "" {
		return MarkerValue{Raw: ""}, true
	}
	// Strip an inline comment for unquoted scalars ("2 # comment").
	if s[0] != '"' && s[0] != '\'' {
		if idx := strings.Index(s, " #"); idx >= 0 {
			s = strings.TrimSpace(s[:idx])
		}
		if idx := strings.Index(s, "\t#"); idx >= 0 {
			s = strings.TrimSpace(s[:idx])
		}
	} else {
		quote := s[0]
		end := strings.IndexByte(s[1:], quote)
		if end >= 0 {
			s = s[1 : end+1]
		} else {
			s = s[1:]
		}
	}
	if s == "" {
		return MarkerValue{Raw: ""}, true
	}
	// Pretty-printed JSON separates entries with a trailing comma.
	s = strings.TrimSuffix(strings.TrimSpace(s), ",")
	mv := MarkerValue{Raw: s}
	if n, err := strconv.Atoi(s); err == nil {
		mv.Declared = n
		mv.Numeric = true
	} else if f, err := strconv.ParseFloat(s, 64); err == nil && f == float64(int(f)) {
		// Accept integral float spellings such as "2.0" (some JSON emitters).
		mv.Declared = int(f)
		mv.Numeric = true
	}
	return mv, true
}

// BatchDetect runs DetectVersion over many documents in order. It is the
// bulk entry point used by the performance gate.
func BatchDetect(documents [][]byte) []Detection {
	results := make([]Detection, len(documents))
	for i, doc := range documents {
		results[i] = DetectVersion(doc)
	}
	return results
}
