package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/0TrustCloud/ultimate_db"
)

const ColdBlobPageID ultimate_db.PageID = 1005

type StorageTier string

const (
	TierHot  StorageTier = "hot"
	TierCold StorageTier = "cold"
)

type BlobStore struct {
	db        *ultimate_db.DB
	hotDir    string
	chunkSize int
}

func NewBlobStore(db *ultimate_db.DB, hotDir string, chunkSize int) *BlobStore {
	if chunkSize <= 0 {
		chunkSize = 1 << 20
	}
	return &BlobStore{db: db, hotDir: hotDir, chunkSize: chunkSize}
}

func (b *BlobStore) hotPath(id string) (string, error) {
	return safeBlobPath(filepath.Join(b.hotDir, "hot"), id)
}

func chunkKey(id string, index int) []byte {
	return []byte(fmt.Sprintf("chunk:%s:%06d", id, index))
}

func chunkPrefix(id string) []byte {
	return []byte("chunk:" + id + ":")
}

func (b *BlobStore) PutHot(id string, data []byte) error {
	if err := os.MkdirAll(filepath.Join(b.hotDir, "hot"), 0o755); err != nil {
		return err
	}
	path, err := b.hotPath(id)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func (b *BlobStore) HotExists(id string) bool {
	path, err := b.hotPath(id)
	if err != nil {
		return false
	}
	_, err = os.Stat(path)
	return err == nil
}

func (b *BlobStore) ReadAll(rec ContentRecord) ([]byte, error) {
	if rec.Tier == TierHot || b.HotExists(rec.ID) {
		path, err := b.hotPath(rec.ID)
		if err != nil {
			return nil, err
		}
		return os.ReadFile(path)
	}
	return b.readCold(rec)
}

func (b *BlobStore) ReadRange(rec ContentRecord, start, end int64) ([]byte, int64, error) {
	if start < 0 {
		start = 0
	}
	if rec.Size == 0 {
		return nil, 0, fmt.Errorf("empty object")
	}
	if end >= rec.Size || end == 0 {
		end = rec.Size - 1
	}
	if start > end {
		return nil, rec.Size, fmt.Errorf("invalid range")
	}
	length := end - start + 1

	if rec.Tier == TierHot || b.HotExists(rec.ID) {
		path, err := b.hotPath(rec.ID)
		if err != nil {
			return nil, rec.Size, err
		}
		f, err := os.Open(path)
		if err != nil {
			return nil, rec.Size, err
		}
		defer f.Close()
		buf := make([]byte, length)
		if _, err := f.ReadAt(buf, start); err != nil {
			return nil, rec.Size, err
		}
		return buf, rec.Size, nil
	}

	data, err := b.readCold(rec)
	if err != nil {
		return nil, rec.Size, err
	}
	if start >= int64(len(data)) {
		return nil, rec.Size, fmt.Errorf("range out of bounds")
	}
	if end >= int64(len(data)) {
		end = int64(len(data)) - 1
	}
	return data[start : end+1], rec.Size, nil
}

func (b *BlobStore) Archive(id string, data []byte) (int, error) {
	if err := b.deleteCold(id); err != nil {
		return 0, err
	}
	chunks := 0
	for offset := 0; offset < len(data); offset += b.chunkSize {
		end := offset + b.chunkSize
		if end > len(data) {
			end = len(data)
		}
		payload := make([]byte, 8+end-offset)
		binary.BigEndian.PutUint32(payload[0:4], uint32(chunks))
		binary.BigEndian.PutUint32(payload[4:8], uint32(end-offset))
		copy(payload[8:], data[offset:end])
		if err := b.writeChunk(id, chunks, payload); err != nil {
			return 0, err
		}
		chunks++
	}
	if path, err := b.hotPath(id); err == nil {
		_ = os.Remove(path)
	}
	return chunks, nil
}

func (b *BlobStore) writeChunk(id string, index int, payload []byte) error {
	txn := b.db.BeginTxn()
	if err := b.db.Write(ColdBlobPageID, txn, chunkKey(id, index), payload, 0); err != nil {
		b.db.CommitTxn(txn)
		return err
	}
	b.db.CommitTxn(txn)
	return nil
}

func (b *BlobStore) readCold(rec ContentRecord) ([]byte, error) {
	chunks, err := b.loadChunkMap(rec.ID)
	if err != nil {
		return nil, err
	}
	if len(chunks) == 0 {
		return nil, fmt.Errorf("cold object %s missing", rec.ID)
	}
	idxs := make([]int, 0, len(chunks))
	for i := range chunks {
		idxs = append(idxs, i)
	}
	sort.Ints(idxs)
	var out []byte
	for _, i := range idxs {
		raw := chunks[i]
		if len(raw) < 8 {
			continue
		}
		n := int(binary.BigEndian.Uint32(raw[4:8]))
		if 8+n > len(raw) {
			continue
		}
		out = append(out, raw[8:8+n]...)
	}
	return out, nil
}

func (b *BlobStore) loadChunkMap(id string) (map[int][]byte, error) {
	txn := b.db.BeginTxn()
	defer b.db.CommitTxn(txn)
	out := make(map[int][]byte)
	err := b.db.Scan(ColdBlobPageID, txn, chunkPrefix(id), func(key, value []byte) bool {
		parts := strings.Split(string(key), ":")
		if len(parts) < 3 {
			return true
		}
		idx, err := strconv.Atoi(parts[2])
		if err != nil {
			return true
		}
		out[idx] = append([]byte(nil), value...)
		return true
	})
	return out, err
}

func (b *BlobStore) deleteCold(id string) error {
	chunks, err := b.loadChunkMap(id)
	if err != nil {
		return err
	}
	for idx := range chunks {
		txn := b.db.BeginTxn()
		_ = b.db.Write(ColdBlobPageID, txn, chunkKey(id, idx), nil, time.Nanosecond)
		b.db.CommitTxn(txn)
	}
	return nil
}

func (b *BlobStore) HotBytes() (int64, error) {
	dir := filepath.Join(b.hotDir, "hot")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	var total int64
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		total += info.Size()
	}
	return total, nil
}