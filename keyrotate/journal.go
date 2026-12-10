package keyrotate

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
)

type stateFileData struct {
	Version int           `json:"version"`
	Records []StateRecord `json:"records"`
}

// SaveJSON serializes the store's current records.
func (s *StateStore) SaveJSON(writer io.Writer) error {
	data := stateFileData{Version: 1, Records: s.Snapshot()}
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(data); err != nil {
		return rejectWrap(CodeInternal, err, "encode rotation state")
	}
	return nil
}

// LoadStateStore reads a state snapshot. Records are re-inserted through the
// bounded LRU so the hard cap is enforced on load as well.
func LoadStateStore(reader io.Reader, maxEntries int) (*StateStore, error) {
	store, err := NewStateStore(maxEntries)
	if err != nil {
		return nil, err
	}
	var data stateFileData
	decoder := json.NewDecoder(reader)
	if err := decoder.Decode(&data); err != nil {
		return nil, rejectWrap(CodeMalformedEnvelope, err, "decode rotation state file")
	}
	for _, record := range data.Records {
		if _, err := store.Put(record); err != nil {
			continue
		}
	}
	return store, nil
}

// SaveStateFileAtomic writes the state snapshot via temp file plus rename so a
// crash never leaves a half-written journal.
func SaveStateFileAtomic(path string, store *StateStore) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return rejectWrap(CodeFileIO, err, "create state directory")
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return rejectWrap(CodeFileIO, err, "create state temp file")
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()
	if err := store.SaveJSON(tmp); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return rejectWrap(CodeFileIO, err, "fsync state file")
	}
	if err := tmp.Close(); err != nil {
		return rejectWrap(CodeFileIO, err, "close state file")
	}
	if err := os.Rename(tmpName, path); err != nil {
		return rejectWrap(CodeFileIO, err, "replace state file")
	}
	committed = true
	syncDirectoryBestEffort(filepath.Dir(path))
	return nil
}
