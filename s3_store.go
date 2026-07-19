package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/0TrustCloud/ultimate_db"
	"github.com/0TrustCloud/ultimate_keystore"
)

// ObjectVersion is one immutable revision of a logical S3 object.
type ObjectVersion struct {
	Bucket      string      `json:"bucket"`
	Key         string      `json:"key"`
	VersionID   string      `json:"version_id"`
	ContentHash string      `json:"content_hash"`
	MIME        string      `json:"mime"`
	Size        int64       `json:"size"`
	ETag        string      `json:"etag"`
	Owner       string      `json:"owner"`
	Deleted     bool        `json:"deleted,omitempty"`
	IsLatest    bool        `json:"is_latest,omitempty"`
	CreatedAt   time.Time   `json:"created_at"`
	Chain       []ChainLink `json:"chain,omitempty"`
}

// S3Store maps logical S3 objects onto ultimate_keystore (B-tree KV under the hood).
// Using the keystore avoids slotted-page overflow on page 1006 under heavy hub publish.
type S3Store struct {
	ks *ultimate_keystore.Keystore
}

func NewS3Store(db *ultimate_db.DB) *S3Store {
	kv := ultimate_db.NewBTreeKVStore(db)
	return &S3Store{ks: ultimate_keystore.NewKeystore(kv)}
}

func s3LatestKey(bucket, key string) []byte {
	return []byte("s3:latest:" + bucket + "/" + key)
}

func s3VersHashKey(bucket, key string) []byte {
	return []byte("s3:vers:" + bucket + "/" + key)
}

func s3BucketKeysSet(bucket string) []byte {
	return []byte("s3:keys:" + bucket)
}

func (s *S3Store) PutVersion(ver ObjectVersion) error {
	if ver.Bucket == "" || ver.Key == "" || ver.VersionID == "" {
		return fmt.Errorf("bucket, key, and version_id required")
	}
	if ver.CreatedAt.IsZero() {
		ver.CreatedAt = time.Now().UTC()
	}
	if ver.ETag == "" {
		ver.ETag = ver.ContentHash
	}
	// Never persist multi-KB SDF JWT chains — they blow metadata frames.
	// Attribution stays on the HTTP response only.
	ver.Chain = nil
	ver.IsLatest = true

	raw, err := json.Marshal(ver)
	if err != nil {
		return err
	}

	txn := s.ks.Begin()
	committed := false
	defer func() {
		if !committed {
			_ = txn.Abort()
		}
	}()

	// Demote previous latest snapshot (hash field) if present.
	if prevRaw, err := s.ks.Get(txn, s3LatestKey(ver.Bucket, ver.Key)); err == nil && len(prevRaw) > 0 {
		var prev ObjectVersion
		if json.Unmarshal(prevRaw, &prev) == nil && prev.VersionID != "" && prev.VersionID != ver.VersionID {
			prev.IsLatest = false
			if prevBytes, mErr := json.Marshal(prev); mErr == nil {
				_ = s.ks.HSet(txn, s3VersHashKey(prev.Bucket, prev.Key), []byte(prev.VersionID), prevBytes)
			}
		}
	}

	if err := s.ks.Set(txn, s3LatestKey(ver.Bucket, ver.Key), raw, 0); err != nil {
		return err
	}
	if err := s.ks.HSet(txn, s3VersHashKey(ver.Bucket, ver.Key), []byte(ver.VersionID), raw); err != nil {
		return err
	}
	if _, err := s.ks.SAdd(txn, s3BucketKeysSet(ver.Bucket), []byte(ver.Key)); err != nil {
		return err
	}
	if err := txn.Commit(); err != nil {
		return err
	}
	committed = true
	return nil
}

func (s *S3Store) GetLatest(bucket, key string) (ObjectVersion, bool, error) {
	txn := s.ks.Begin()
	defer func() { _ = txn.Abort() }()

	raw, err := s.ks.Get(txn, s3LatestKey(bucket, key))
	if err != nil || len(raw) == 0 {
		return ObjectVersion{}, false, nil
	}
	var ver ObjectVersion
	if err := json.Unmarshal(raw, &ver); err != nil {
		return ObjectVersion{}, false, err
	}
	ver.IsLatest = true
	return ver, true, nil
}

func (s *S3Store) GetVersion(bucket, key, versionID string) (ObjectVersion, bool, error) {
	versionID = strings.TrimSpace(versionID)
	if versionID == "" {
		return s.GetLatest(bucket, key)
	}
	txn := s.ks.Begin()
	defer func() { _ = txn.Abort() }()

	raw, err := s.ks.HGet(txn, s3VersHashKey(bucket, key), []byte(versionID))
	if err != nil || len(raw) == 0 {
		return ObjectVersion{}, false, nil
	}
	var ver ObjectVersion
	if err := json.Unmarshal(raw, &ver); err != nil {
		return ObjectVersion{}, false, err
	}
	return ver, true, nil
}

func (s *S3Store) ListVersions(bucket, key string) ([]ObjectVersion, error) {
	txn := s.ks.Begin()
	defer func() { _ = txn.Abort() }()

	all, err := s.ks.HGetAll(txn, s3VersHashKey(bucket, key))
	if err != nil {
		return nil, err
	}
	out := make([]ObjectVersion, 0, len(all))
	for _, raw := range all {
		var ver ObjectVersion
		if json.Unmarshal(raw, &ver) != nil || ver.VersionID == "" {
			continue
		}
		out = append(out, ver)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	for i := range out {
		out[i].IsLatest = false
	}
	for i := len(out) - 1; i >= 0; i-- {
		if !out[i].Deleted {
			out[i].IsLatest = true
			break
		}
		if i == 0 {
			out[i].IsLatest = true
		}
	}
	return out, nil
}

func (s *S3Store) ListObjects(bucket, prefix string, limit int) ([]ObjectVersion, error) {
	if limit <= 0 {
		limit = 1000
	}
	txn := s.ks.Begin()
	defer func() { _ = txn.Abort() }()

	members, err := s.ks.SMembers(txn, s3BucketKeysSet(bucket))
	if err != nil {
		return nil, err
	}
	var out []ObjectVersion
	for _, m := range members {
		key := string(m)
		if prefix != "" && !strings.HasPrefix(key, prefix) {
			continue
		}
		raw, err := s.ks.Get(txn, s3LatestKey(bucket, key))
		if err != nil || len(raw) == 0 {
			continue
		}
		var ver ObjectVersion
		if json.Unmarshal(raw, &ver) != nil || ver.Deleted {
			continue
		}
		ver.IsLatest = true
		out = append(out, ver)
		if len(out) >= limit {
			break
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

func (s *S3Store) AppendChain(bucket, key, versionID string, link ChainLink) error {
	// Chains intentionally not persisted in keystore meta (size). No-op success.
	_ = link
	ver, ok, err := s.GetVersion(bucket, key, versionID)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("version not found")
	}
	// Keep version record as-is without expanding chain.
	_ = ver
	return nil
}

func normalizeBucket(b string) (string, error) {
	b = strings.ToLower(strings.TrimSpace(b))
	if b == "" || len(b) > 63 {
		return "", fmt.Errorf("invalid bucket")
	}
	for _, r := range b {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '.' {
			continue
		}
		return "", fmt.Errorf("invalid bucket")
	}
	if strings.HasPrefix(b, "-") || strings.HasSuffix(b, "-") || strings.Contains(b, "..") {
		return "", fmt.Errorf("invalid bucket")
	}
	return b, nil
}

func normalizeObjectKey(key string) (string, error) {
	key = strings.TrimSpace(key)
	key = strings.TrimPrefix(key, "/")
	if key == "" || len(key) > 1024 {
		return "", fmt.Errorf("invalid key")
	}
	if strings.Contains(key, "..") || strings.Contains(key, "\\") {
		return "", fmt.Errorf("invalid key")
	}
	return key, nil
}

func objectID(bucket, key string) string {
	return bucket + "/" + key
}
