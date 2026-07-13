package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBlobHotColdRoundTrip(t *testing.T) {
	dir := "data/test-cdn"
	_ = os.RemoveAll(dir)
	_ = os.MkdirAll(dir, 0o755)
	dbPath := filepath.Join(dir, "test.db")
	walPath := filepath.Join(dir, "test.wal")
	db, err := openDatabase(dbPath, walPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	blobs := NewBlobStore(db, dir, 32)
	payload := []byte("fake-image-bytes-for-cdn-test")
	id := contentAddress(payload)
	if err := blobs.PutHot(id, payload); err != nil {
		t.Fatal(err)
	}
	rec := ContentRecord{ID: id, Size: int64(len(payload)), Tier: TierHot}
	got, err := blobs.ReadAll(rec)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("hot read mismatch: %v", err)
	}
	chunks, err := blobs.Archive(id, payload)
	if err != nil || chunks < 1 {
		t.Fatalf("archive failed: chunks=%d err=%v", chunks, err)
	}
	rec.Tier = TierCold
	got, err = blobs.ReadAll(rec)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("cold read mismatch: %v", err)
	}
	if blobs.HotExists(id) {
		t.Fatal("hot file should be removed after archive")
	}
}

func TestClassifyMIME(t *testing.T) {
	if kind, ok := classifyMIME("image/png"); !ok || kind != KindImage {
		t.Fatalf("expected image")
	}
	if kind, ok := classifyMIME("audio/mpeg"); !ok || kind != KindAudio {
		t.Fatalf("expected audio")
	}
	if kind, ok := classifyMIME("video/mp4"); !ok || kind != KindVideo {
		t.Fatalf("expected video")
	}
}

func TestParseRangeHeader(t *testing.T) {
	rng, ok, err := parseRangeHeader("bytes=0-99", 1000)
	if err != nil || !ok || rng.start != 0 || rng.end != 99 {
		t.Fatalf("unexpected range: %+v ok=%v err=%v", rng, ok, err)
	}
}

func TestStoreTier(t *testing.T) {
	dir := "data/test-tier"
	_ = os.RemoveAll(dir)
	_ = os.MkdirAll(dir, 0o755)
	db, err := openDatabase(filepath.Join(dir, "s.db"), filepath.Join(dir, "s.wal"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := NewStore(db)
	rec := ContentRecord{
		ID: "abc", MIME: "image/png", Kind: KindImage, Size: 3, Hash: "abc",
		Originator: "user", Tier: TierHot, CreatedAt: time.Now().UTC(), LastAccess: time.Now().UTC(),
	}
	if err := store.Put(rec); err != nil {
		t.Fatal(err)
	}
	if err := store.SetTier("abc", TierCold, 2); err != nil {
		t.Fatal(err)
	}
	got, ok, err := store.Get("abc")
	if err != nil || !ok || got.Tier != TierCold || got.Chunks != 2 {
		t.Fatalf("tier update failed: %+v", got)
	}
}