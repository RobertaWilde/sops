package sops

import (
	"fmt"

	"github.com/getsops/sops/v3/keyrotation"
	"github.com/getsops/sops/v3/keys"
	"github.com/getsops/sops/v3/shamir"
)

// GetDataKeyWithVersionRouting retrieves the data key using key-version
// routing with bounded automatic fallback.
//
// The file's KeyVersion marker selects the first master key version to try.
// When that version cannot decrypt, older versions are tried in order, never
// exceeding the runner's fallback budget. Every attempt is recorded by the
// keyrotation runner for observability. Files without a version marker are
// routed to the newest available version and remain fully supported, so the
// on-disk format stays backwards compatible.
//
// Shamir multi-group documents are supported: each key group is routed
// independently and the recovered parts are combined as usual.
func (m *Metadata) GetDataKeyWithVersionRouting(runner *keyrotation.Runner) ([]byte, error) {
	if m.DataKey != nil {
		return m.DataKey, nil
	}
	if runner == nil {
		return nil, fmt.Errorf("keyrotation runner is required for version-routed decryption")
	}
	getDataKeyErr := getDataKeyError{
		RequiredSuccessfulKeyGroups: m.ShamirThreshold,
		GroupResults:                make([]error, len(m.KeyGroups)),
	}
	var parts [][]byte
	for groupIndex, group := range m.KeyGroups {
		part, _, err := runner.DecryptKeyGroup(
			fmt.Sprintf("keygroup-%d", groupIndex),
			m.KeyVersion,
			[]keys.MasterKey(group),
		)
		if err == nil {
			parts = append(parts, part)
		}
		getDataKeyErr.GroupResults[groupIndex] = err
	}

	var dataKey []byte
	if len(m.KeyGroups) > 1 {
		if len(parts) < m.ShamirThreshold {
			return nil, &getDataKeyErr
		}
		var err error
		dataKey, err = shamir.Combine(parts)
		if err != nil {
			return nil, fmt.Errorf("could not get data key from shamir parts: %s", err)
		}
	} else {
		if len(parts) != 1 {
			return nil, &getDataKeyErr
		}
		dataKey = parts[0]
	}
	log.Info("Data key recovered successfully through version routing")
	m.DataKey = dataKey
	return dataKey, nil
}

// VersionRoutingProbe enumerates every key version that can decrypt the
// document within the fallback budget, without stopping at the first
// success. It backs the "multiple versions can decrypt" observability case
// and returns the per-group decryptable version sets.
func (m *Metadata) VersionRoutingProbe(runner *keyrotation.Runner) (map[int][]string, error) {
	if runner == nil {
		return nil, fmt.Errorf("keyrotation runner is required for version routing probes")
	}
	result := make(map[int][]string, len(m.KeyGroups))
	for groupIndex, group := range m.KeyGroups {
		_, decryptable, err := runner.ProbeKeyGroup(
			fmt.Sprintf("keygroup-%d", groupIndex),
			m.KeyVersion,
			[]keys.MasterKey(group),
		)
		if err != nil {
			return result, err
		}
		result[groupIndex] = decryptable
	}
	return result, nil
}
