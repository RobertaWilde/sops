package metacompat

import (
	"fmt"
)

// WriteOptions controls the write-side compatibility judgment.
type WriteOptions struct {
	// Target is the metadata format version to write. Zero defaults to
	// FormatV1 (the legacy, maximally compatible wire format).
	Target FormatVersion
	// AllowLossyDowngrade removes blocking v2-only extensions instead of
	// returning a BlockingFieldError. Each removed field is recorded.
	AllowLossyDowngrade bool
	// ApplyDefaults fills version-native fields that are absent using the
	// table defaults (for example mac_algorithm=HMAC-SHA256 in v2).
	ApplyDefaults bool
	// Table overrides the default mapping table.
	Table *SchemaTable
}

// FieldChange describes one mapping applied while planning a write.
type FieldChange struct {
	Canonical string
	FromWire  string
	ToWire    string
	Action    DowngradeBehavior
	Reason    string
}

// WritePlan is the result of the write-before judgment: a transformed
// metadata document ready for serialization plus every mapping change and
// every explicit compatibility finding.
type WritePlan struct {
	Target     FormatVersion
	Document   map[string]any
	Changes    []FieldChange
	Dropped    []Finding
	Blocking   []Finding
	AllowLossy bool
}

// PlanWrite judges a metadata map against the field-mapping table for the
// requested target version and returns a mapped document. It is the single
// write-side gate used by the SOPS stores layer and by batch migration tooling.
//
// When the target cannot represent a field and the field is marked
// DowngradeBlock, the plan carries Blocking findings and a
// *BlockingFieldError is returned unless AllowLossyDowngrade is set; in the
// lossy case the extension is removed and recorded as a dropped finding.
func PlanWrite(meta map[string]any, target FormatVersion, opts WriteOptions) (*WritePlan, error) {
	table := opts.Table
	if table == nil {
		table = MustDefaultTable()
	}
	if target == 0 {
		target = FormatV1
	}
	plan := &WritePlan{
		Target:     target,
		Document:   cloneMap(meta),
		AllowLossy: opts.AllowLossyDowngrade,
	}

	// The version marker is normalized first and unconditionally: downgrading
	// to v1 omits it (absence == legacy v1); writing v2 sets the canonical
	// numeric marker even when the source document had none.
	planVersionMarker(plan, meta, target)

	for _, f := range table.Fields() {
		if f.Canonical == "key_groups[].quorum" {
			planQuorum(plan, meta, f, target, opts)
			continue
		}

		if f.Canonical == "metadata_version" {
			continue
		}

		srcKey, present := findPresentWireKey(meta, f, target)
		if !present {
			if opts.ApplyDefaults && f.Default != "" && target >= f.Since && f.WireNames[target] != "" {
				dst := f.WireNames[target]
				plan.Document[dst] = f.Default
				plan.Changes = append(plan.Changes, FieldChange{
					Canonical: f.Canonical,
					ToWire:    dst,
					Action:    DowngradeDefault,
					Reason:    fmt.Sprintf("applied table default %q for %s", f.Default, target.String()),
				})
			}
			continue
		}
		value := meta[srcKey]

		if target < f.Since {
			planDowngradeField(plan, f, srcKey, value, target, opts)
			continue
		}

		dst := f.WireNames[target]
		if dst == "" {
			dst = f.Canonical
		}
		removeAllWireVariants(plan.Document, f, srcKey)
		plan.Document[dst] = value
		if srcKey != dst {
			plan.Changes = append(plan.Changes, FieldChange{
				Canonical: f.Canonical, FromWire: srcKey, ToWire: dst, Action: DowngradeMap,
				Reason: fmt.Sprintf("mapped wire name for %s", target.String()),
			})
		} else {
			plan.Changes = append(plan.Changes, FieldChange{
				Canonical: f.Canonical, FromWire: srcKey, ToWire: dst, Action: DowngradeKeep,
				Reason: "wire name unchanged",
			})
		}
	}

	if len(plan.Blocking) > 0 && !opts.AllowLossyDowngrade {
		return plan, &BlockingFieldError{Target: target, Blocking: plan.Blocking}
	}
	return plan, nil
}

// DowngradeDocument is a convenience wrapper around PlanWrite targeting v1.
func DowngradeDocument(meta map[string]any, allowLossy bool, table *SchemaTable) (*WritePlan, error) {
	return PlanWrite(meta, FormatV1, WriteOptions{
		AllowLossyDowngrade: allowLossy,
		ApplyDefaults:       true,
		Table:               table,
	})
}

func planVersionMarker(plan *WritePlan, meta map[string]any, target FormatVersion) {
	const canonical = "metadata_version"
	srcRaw, hadMarker := meta[canonical]
	delete(plan.Document, canonical)
	if target == FormatV2 {
		plan.Document[canonical] = int(FormatV2)
		from := ""
		if hadMarker {
			from = fmt.Sprintf("%v", srcRaw)
		}
		plan.Changes = append(plan.Changes, FieldChange{
			Canonical: canonical, FromWire: from, ToWire: canonical, Action: DowngradeMap,
			Reason: "marker normalized to metadata_version=2",
		})
		return
	}
	plan.Changes = append(plan.Changes, FieldChange{
		Canonical: canonical, FromWire: wireValueString(srcRaw, hadMarker), ToWire: "", Action: DowngradeMap,
		Reason: "v1 output omits the metadata_version marker so legacy tools classify the file as v1",
	})
}

func wireValueString(v any, ok bool) string {
	if !ok {
		return ""
	}
	return fmt.Sprintf("%v", v)
}

func planDowngradeField(plan *WritePlan, f FieldMapping, srcKey string, value any, target FormatVersion, opts WriteOptions) {
	switch f.Downgrade {
	case DowngradeBlock:
		finding := Finding{
			Code:       CodeBlockingField,
			Severity:   SeverityError,
			Field:      f.Canonical,
			Message:    f.Incompatible,
			Resolution: f.Resolution,
		}
		plan.Blocking = append(plan.Blocking, finding)
		if opts.AllowLossyDowngrade {
			removeAllWireVariants(plan.Document, f, srcKey)
			plan.Dropped = append(plan.Dropped, Finding{
				Code:       CodeDowngradeDropped,
				Severity:   SeverityWarning,
				Field:      f.Canonical,
				Message:    "blocking field removed because lossy downgrade was explicitly allowed: " + f.Incompatible,
				Resolution: f.Resolution,
			})
			plan.Changes = append(plan.Changes, FieldChange{
				Canonical: f.Canonical, FromWire: srcKey, ToWire: "", Action: DowngradeBlock, Reason: "forced drop",
			})
		}
		return
	case DowngradeDefault:
		removeAllWireVariants(plan.Document, f, srcKey)
		plan.Dropped = append(plan.Dropped, Finding{
			Code:       CodeDowngradeDefaulted,
			Severity:   SeverityWarning,
			Field:      f.Canonical,
			Message:    fmt.Sprintf("field %q is native to %s and absent in %s; %s", f.Canonical, f.Since, target, f.Incompatible),
			Resolution: "safe: the target format applies its built-in default " + f.Default,
		})
		plan.Changes = append(plan.Changes, FieldChange{
			Canonical: f.Canonical, FromWire: srcKey, ToWire: "", Action: DowngradeDefault,
			Reason: "omitted; v1 default " + f.Default,
		})
		return
	case DowngradeDrop:
		removeAllWireVariants(plan.Document, f, srcKey)
		plan.Dropped = append(plan.Dropped, Finding{
			Code:       CodeDowngradeDropped,
			Severity:   SeverityWarning,
			Field:      f.Canonical,
			Message:    fmt.Sprintf("field %q cannot be represented in %s and was dropped: %s", f.Canonical, target, f.Incompatible),
			Resolution: f.Resolution,
		})
		plan.Changes = append(plan.Changes, FieldChange{
			Canonical: f.Canonical, FromWire: srcKey, ToWire: "", Action: DowngradeDrop, Reason: "dropped",
		})
		return
	default:
		// DowngradeMap / DowngradeKeep for a field introduced later than the
		// target (unusual): map to the target wire name when known.
		dst := f.WireNames[target]
		removeAllWireVariants(plan.Document, f, srcKey)
		if dst != "" {
			plan.Document[dst] = value
		}
		plan.Changes = append(plan.Changes, FieldChange{
			Canonical: f.Canonical, FromWire: srcKey, ToWire: dst, Action: f.Downgrade,
			Reason: fmt.Sprintf("mapped for %s", target.String()),
		})
	}
}

func planQuorum(plan *WritePlan, meta map[string]any, f FieldMapping, target FormatVersion, opts WriteOptions) {
	groups, ok := meta["key_groups"].([]any)
	if !ok {
		return
	}
	hasQuorum := false
	for _, g := range groups {
		if gm, ok := g.(map[string]any); ok {
			if _, ok := gm["quorum"]; ok {
				hasQuorum = true
				break
			}
		}
	}
	if !hasQuorum || target >= FormatV2 {
		return
	}
	finding := Finding{
		Code:       CodeBlockingField,
		Severity:   SeverityError,
		Field:      f.Canonical,
		Message:    f.Incompatible,
		Resolution: f.Resolution,
	}
	plan.Blocking = append(plan.Blocking, finding)
	if opts.AllowLossyDowngrade {
		clonedGroups := make([]any, len(groups))
		for i, g := range groups {
			if gm, ok := g.(map[string]any); ok {
				cloned := cloneMap(gm)
				delete(cloned, "quorum")
				clonedGroups[i] = cloned
			} else {
				clonedGroups[i] = g
			}
		}
		plan.Document["key_groups"] = clonedGroups
		plan.Dropped = append(plan.Dropped, Finding{
			Code:       CodeDowngradeDropped,
			Severity:   SeverityWarning,
			Field:      f.Canonical,
			Message:    "per-group quorum removed because lossy downgrade was explicitly allowed",
			Resolution: f.Resolution,
		})
	}
}

// removeAllWireVariants deletes every known wire key of f from doc except
// keepKey (which the caller may re-set).
func removeAllWireVariants(doc map[string]any, f FieldMapping, keepKey string) {
	for _, name := range f.AllWireNames() {
		if name == keepKey {
			continue
		}
		delete(doc, name)
	}
	if keepKey != "" {
		delete(doc, keepKey)
	}
}

func cloneMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
