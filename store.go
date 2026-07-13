package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/0TrustCloud/ultimate_db"
)

const (
	ContentPageID ultimate_db.PageID = 1004
	ModPageID     ultimate_db.PageID = 1005
)

type ContentRecord struct {
	ID         string      `json:"id"`
	MIME       string      `json:"mime"`
	Kind       MediaKind   `json:"kind"`
	Title      string      `json:"title,omitempty"`
	Size       int64       `json:"size"`
	Hash       string      `json:"hash"`
	Originator string      `json:"originator"`
	Tier       StorageTier `json:"tier"`
	Chunks     int         `json:"chunks,omitempty"`
	CreatedAt  time.Time   `json:"created_at"`
	LastAccess time.Time   `json:"last_access"`
	Chain      []ChainLink `json:"chain"`
	Status     string      `json:"status,omitempty"`
}

type Store struct {
	db *ultimate_db.DB
}

func NewStore(db *ultimate_db.DB) *Store {
	return &Store{db: db}
}

func contentKey(id string) []byte {
	return []byte("content:" + id)
}

func (s *Store) commitWrite(key []byte, val []byte) error {
	txn := s.db.BeginTxn()
	if err := s.db.Write(ContentPageID, txn, key, val, 0); err != nil {
		s.db.CommitTxn(txn)
		return err
	}
	s.db.CommitTxn(txn)
	return nil
}

func (s *Store) Put(rec ContentRecord) error {
	if rec.Tier == "" {
		rec.Tier = TierHot
	}
	if rec.LastAccess.IsZero() {
		rec.LastAccess = time.Now().UTC()
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return s.commitWrite(contentKey(rec.ID), raw)
}

func (s *Store) SetStatus(id, status string) error {
	rec, ok, err := s.Get(id)
	if err != nil || !ok {
		return fmt.Errorf("content not found")
	}
	rec.Status = status
	return s.Put(rec)
}

func (s *Store) ListRecent(limit int) ([]ContentRecord, error) {
	if limit <= 0 {
		limit = 40
	}
	var recs []ContentRecord
	txn := s.db.BeginTxn()
	s.db.Scan(ContentPageID, txn, []byte("content:"), func(_, v []byte) bool {
		var rec ContentRecord
		if json.Unmarshal(v, &rec) == nil {
			recs = append(recs, rec)
		}
		return true
	})
	s.db.CommitTxn(txn)
	sort.Slice(recs, func(i, j int) bool { return recs[i].CreatedAt.After(recs[j].CreatedAt) })
	if len(recs) > limit {
		recs = recs[:limit]
	}
	return recs, nil
}

func (s *Store) Get(id string) (ContentRecord, bool, error) {
	txn := s.db.BeginTxn()
	defer s.db.CommitTxn(txn)
	raw, err := s.db.Read(ContentPageID, txn, contentKey(id))
	if err != nil || len(raw) == 0 {
		return ContentRecord{}, false, nil
	}
	var rec ContentRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return ContentRecord{}, false, err
	}
	return rec, true, nil
}

func (s *Store) Touch(id string) error {
	rec, ok, err := s.Get(id)
	if err != nil || !ok {
		return err
	}
	rec.LastAccess = time.Now().UTC()
	return s.Put(rec)
}

func (s *Store) SetTier(id string, tier StorageTier, chunks int) error {
	rec, ok, err := s.Get(id)
	if err != nil || !ok {
		return fmt.Errorf("content %s not found", id)
	}
	rec.Tier = tier
	rec.Chunks = chunks
	return s.Put(rec)
}

func (s *Store) AppendChain(id string, link ChainLink) error {
	rec, ok, err := s.Get(id)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("content %s not found", id)
	}
	rec.Chain = append(rec.Chain, link)
	return s.Put(rec)
}

func (s *Store) ListHotOlderThan(cutoff time.Time) ([]ContentRecord, error) {
	return s.scanFilter(func(rec ContentRecord) bool {
		return rec.Tier == TierHot && rec.LastAccess.Before(cutoff)
	})
}

func (s *Store) ListHot() ([]ContentRecord, error) {
	return s.scanFilter(func(rec ContentRecord) bool {
		return rec.Tier == TierHot
	})
}

func (s *Store) ListByOriginator(user string, limit int) ([]ContentRecord, error) {
	user = strings.TrimSpace(user)
	recs, err := s.scanFilter(func(rec ContentRecord) bool {
		return rec.Originator == user
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(recs, func(i, j int) bool {
		return recs[i].CreatedAt.After(recs[j].CreatedAt)
	})
	if limit > 0 && len(recs) > limit {
		recs = recs[:limit]
	}
	return recs, nil
}

func (s *Store) scanFilter(match func(ContentRecord) bool) ([]ContentRecord, error) {
	txn := s.db.BeginTxn()
	defer s.db.CommitTxn(txn)
	var out []ContentRecord
	err := s.db.Scan(ContentPageID, txn, []byte("content:"), func(_, value []byte) bool {
		var rec ContentRecord
		if json.Unmarshal(value, &rec) != nil {
			return true
		}
		if match(rec) {
			out = append(out, rec)
		}
		return true
	})
	return out, err
}