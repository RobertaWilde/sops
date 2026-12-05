// Package keyrotation implements key-version routing with bounded automatic
// fallback for SOPS decryption.
//
// During a key rotation, part of the fleet is typically encrypted with the
// new key while older files remain encrypted with previous versions. This
// package routes each file to the master key version its metadata points at
// and, when that version cannot decrypt the data key, falls back to older
// versions, never exceeding a configurable attempt budget. Every routing
// decision and decryption attempt is recorded in an observable trace, and a
// file-agnostic version registry keeps concurrent rotations consistent.
package keyrotation

import (
	"fmt"
	"sort"

	"github.com/sirupsen/logrus"

	"github.com/getsops/sops/v3/keys"
	"github.com/getsops/sops/v3/logging"
)

var log *logrus.Logger

func init() {
	log = logging.NewLogger("KEYROTATION")
}

// DefaultMaxFallbacks is the default cap on the number of older versions
// tried after the routed version fails. It is deliberately small: the
// primary version is expected to work, so fallback is an exceptional path.
const DefaultMaxFallbacks = 3

// VersionedMasterKey is optionally implemented by master keys that carry an
// explicit version. Master keys not implementing it are treated as
// unversioned legacy keys and still routed, preserving compatibility with
// every existing SOPS backend.
type VersionedMasterKey interface {
	keys.MasterKey
	// KeyVersion returns the version of the key material this master key
	// holds. An empty string means the key has no version marker.
	KeyVersion() string
	// KeyIdentity returns the stable identity shared by all versions of the
	// same key (for example a KMS key ARN without its version suffix).
	KeyIdentity() string
}

// KeyVersionOf returns the version of a master key, or "" when the key does
// not carry a version marker.
func KeyVersionOf(key keys.MasterKey) string {
	if versioned, ok := key.(VersionedMasterKey); ok {
		return versioned.KeyVersion()
	}
	return ""
}

// KeyIdentityOf returns the stable identity of a master key. Versioned keys
// report their explicit identity; other keys use their string
// representation, which is already stable per backend.
func KeyIdentityOf(key keys.MasterKey) string {
	if versioned, ok := key.(VersionedMasterKey); ok {
		if identity := versioned.KeyIdentity(); identity != "" {
			return identity
		}
	}
	return key.ToString()
}

// Candidate is one ordered decryption attempt: a master key together with
// the routing information that explains why it is being tried.
type Candidate struct {
	Key      keys.MasterKey
	Identity string
	Version  string
	// Fallback is zero for the routed version and increments by one for
	// every older version tried afterwards.
	Fallback int
	// Routed indicates whether this candidate was the version the file was
	// routed to (true) or an automatic fallback candidate (false).
	Routed bool
}

// Route describes the routing plan produced for a single key group.
type Route struct {
	// FileVersion is the version marker stored in the file metadata. It is
	// empty for files written before version routing existed.
	FileVersion string
	// HasVersionMarker reports whether the file carried an explicit version.
	HasVersionMarker bool
	// Candidates are the master keys to try, in order. The first element is
	// the routed version; subsequent elements are bounded fallbacks.
	Candidates []Candidate
	// Truncated is true when at least one key was dropped because the
	// fallback budget was exhausted.
	Truncated bool
}

// Config controls router behavior.
type Config struct {
	// MaxFallbacks caps how many older versions are tried after the routed
	// version fails. Zero means only the routed version is tried. A negative
	// value selects DefaultMaxFallbacks.
	MaxFallbacks int
}

// scoredKey is a master key annotated with its position in the registry
// ranking and its original index inside the key group.
type scoredKey struct {
	key      keys.MasterKey
	identity string
	version  string
	rank     int
	known    bool
	index    int
}

// Router produces bounded, version-aware decryption plans from a key group
// and a registry of currently available versions.
type Router struct {
	registry *Registry
	config   Config
}

// NewRouter builds a Router. A nil registry is accepted and treated as an
// empty registry, in which case routing falls back to the file-provided key
// ordering.
func NewRouter(registry *Registry, config Config) *Router {
	if registry == nil {
		registry = NewRegistry(nil)
	}
	if config.MaxFallbacks < 0 {
		config.MaxFallbacks = DefaultMaxFallbacks
	}
	return &Router{registry: registry, config: config}
}

// Plan computes the routing plan for a key group. The function is pure with
// respect to the registry snapshot taken at entry, which guarantees that a
// concurrent rotation cannot reshuffle candidates mid-route.
func (r *Router) Plan(fileVersion string, group []keys.MasterKey) Route {
	snapshot := r.registry.Snapshot()
	route := Route{
		FileVersion:      fileVersion,
		HasVersionMarker: fileVersion != "",
	}
	if len(group) == 0 {
		return route
	}

	scoredKeys := make([]scoredKey, 0, len(group))
	for index, key := range group {
		identity := KeyIdentityOf(key)
		version := KeyVersionOf(key)
		keyRank, known := rank(snapshot, identity, version)
		if !known {
			// Unknown versions (rotated away or unregistered) sort after
			// every known version, while keeping their relative group
			// order through their original index.
			keyRank = -1
		}
		scoredKeys = append(scoredKeys, scoredKey{
			key:      key,
			identity: identity,
			version:  version,
			rank:     keyRank,
			known:    known,
			index:    index,
		})
	}

	// Stable sort by descending rank so the newest available version leads.
	// Unknown and unversioned keys keep a deterministic order by their
	// original position in the group.
	sort.SliceStable(scoredKeys, func(i, j int) bool {
		left, right := scoredKeys[i], scoredKeys[j]
		if left.known != right.known {
			return left.known
		}
		if left.rank != right.rank {
			return left.rank > right.rank
		}
		return left.index < right.index
	})

	routedIndex := r.pickRoutedIndex(scoredKeys, fileVersion)
	ordered := make([]scoredKey, 0, len(scoredKeys))
	if routedIndex >= 0 {
		ordered = append(ordered, scoredKeys[routedIndex])
	}
	for index, item := range scoredKeys {
		if index == routedIndex {
			continue
		}
		ordered = append(ordered, item)
	}

	limit := r.config.MaxFallbacks + 1
	if len(ordered) > limit {
		route.Truncated = true
		ordered = ordered[:limit]
	}
	route.Candidates = make([]Candidate, 0, len(ordered))
	// When the marked version was rotated away, no candidate qualifies as a
	// clean registry route, so the leading attempt carries fallback
	// semantics even though it is tried first.
	markerMissing := route.HasVersionMarker && routedIndex < 0
	for position, item := range ordered {
		// Position 0 is the routed attempt (fallback 0). Every subsequent
		// candidate costs one fallback, enforced by the hard limit above.
		route.Candidates = append(route.Candidates, Candidate{
			Key:      item.key,
			Identity: item.identity,
			Version:  item.version,
			Fallback: position,
			Routed:   position == 0 && !markerMissing && (route.HasVersionMarker || item.known),
		})
	}
	log.WithFields(logrus.Fields{
		"file_version":  fileVersion,
		"has_marker":    route.HasVersionMarker,
		"candidates":    len(route.Candidates),
		"max_fallbacks": r.config.MaxFallbacks,
		"group_size":    len(group),
		"truncated":     route.Truncated,
	}).Debug("Key version route planned")
	return route
}

// pickRoutedIndex returns the index within the rank-sorted slice of the key
// the file is routed to, or -1 when no usable key exists in the group.
func (r *Router) pickRoutedIndex(items []scoredKey, fileVersion string) int {
	if len(items) == 0 {
		return -1
	}
	if fileVersion == "" {
		// Legacy file without a version marker: route to the newest
		// available version, which is the first element after ranking.
		return 0
	}
	for index, item := range items {
		// Only a version still present in the registry counts as a clean
		// route. A matching key that has been rotated away (unknown to the
		// registry snapshot) is treated as a fallback so it cannot shadow
		// the newest known version.
		if item.known && item.version == fileVersion {
			return index
		}
	}
	// The marked version is absent from the group (for example it was
	// rotated away). Return -1 so the caller keeps the rank order and
	// treats the first candidate as a fallback rather than a clean route.
	log.WithFields(logrus.Fields{
		"file_version": fileVersion,
	}).Warn("File key version is not available in the key group; trying newest known version with fallback semantics")
	return -1
}

// String renders a route for diagnostics.
func (route Route) String() string {
	return fmt.Sprintf("Route(file_version=%q, candidates=%d)", route.FileVersion, len(route.Candidates))
}
