package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestS3MVCCVersions(t *testing.T) {
	dir := "data/test-s3"
	_ = os.RemoveAll(dir)
	_ = os.MkdirAll(dir, 0o755)
	dbPath := filepath.Join(dir, "test.db")
	walPath := filepath.Join(dir, "test.wal")
	db, err := openDatabase(dbPath, walPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	s3 := NewS3Store(db)
	v1 := ObjectVersion{
		Bucket:      "docs",
		Key:         "readme.txt",
		VersionID:   "v1hash",
		ContentHash: "v1hash",
		MIME:        "text/plain",
		Size:        5,
		ETag:        "v1hash",
		Owner:       "alice",
		CreatedAt:   time.Now().UTC().Add(-time.Minute),
	}
	if err := s3.PutVersion(v1); err != nil {
		t.Fatal(err)
	}
	v2 := ObjectVersion{
		Bucket:      "docs",
		Key:         "readme.txt",
		VersionID:   "v2hash",
		ContentHash: "v2hash",
		MIME:        "text/plain",
		Size:        9,
		ETag:        "v2hash",
		Owner:       "alice",
		CreatedAt:   time.Now().UTC(),
	}
	if err := s3.PutVersion(v2); err != nil {
		t.Fatal(err)
	}

	latest, ok, err := s3.GetLatest("docs", "readme.txt")
	if err != nil || !ok {
		t.Fatalf("latest: ok=%v err=%v", ok, err)
	}
	if latest.VersionID != "v2hash" || latest.Size != 9 {
		t.Fatalf("expected v2 latest, got %+v", latest)
	}

	old, ok, err := s3.GetVersion("docs", "readme.txt", "v1hash")
	if err != nil || !ok || old.VersionID != "v1hash" {
		t.Fatalf("v1 missing: ok=%v err=%v ver=%+v", ok, err, old)
	}

	vers, err := s3.ListVersions("docs", "readme.txt")
	if err != nil || len(vers) < 2 {
		t.Fatalf("versions: len=%d err=%v", len(vers), err)
	}
	var latestCount int
	for _, v := range vers {
		if v.IsLatest {
			latestCount++
			if v.VersionID != "v2hash" {
				t.Fatalf("IsLatest should be v2, got %s", v.VersionID)
			}
		}
	}
	if latestCount != 1 {
		t.Fatalf("expected one IsLatest, got %d", latestCount)
	}

	// Tombstone delete
	del := ObjectVersion{
		Bucket:      "docs",
		Key:         "readme.txt",
		VersionID:   "del-1",
		ContentHash: "v2hash",
		Owner:       "alice",
		Deleted:     true,
		CreatedAt:   time.Now().UTC(),
	}
	if err := s3.PutVersion(del); err != nil {
		t.Fatal(err)
	}
	latest, ok, err = s3.GetLatest("docs", "readme.txt")
	if err != nil || !ok || !latest.Deleted {
		t.Fatalf("expected delete marker latest: ok=%v deleted=%v err=%v", ok, latest.Deleted, err)
	}

	listed, err := s3.ListObjects("docs", "readme", 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range listed {
		if it.Key == "readme.txt" {
			t.Fatal("deleted object should not appear in list")
		}
	}

	// New live key
	other := ObjectVersion{
		Bucket: "docs", Key: "guide.md", VersionID: "g1", ContentHash: "g1",
		MIME: "text/markdown", Size: 3, ETag: "g1", Owner: "bob", CreatedAt: time.Now().UTC(),
	}
	if err := s3.PutVersion(other); err != nil {
		t.Fatal(err)
	}
	listed, err = s3.ListObjects("docs", "", 100)
	if err != nil || len(listed) != 1 || listed[0].Key != "guide.md" {
		t.Fatalf("list after delete: %+v err=%v", listed, err)
	}
}

func TestNormalizeBucketKey(t *testing.T) {
	if _, err := normalizeBucket("My_Bucket"); err == nil {
		t.Fatal("underscore should fail")
	}
	b, err := normalizeBucket("My-Bucket.1")
	if err != nil || b != "my-bucket.1" {
		t.Fatalf("got %q err=%v", b, err)
	}
	if _, err := normalizeObjectKey("../etc/passwd"); err == nil {
		t.Fatal("path traversal should fail")
	}
	k, err := normalizeObjectKey("/a/b/c.txt")
	if err != nil || k != "a/b/c.txt" {
		t.Fatalf("got %q err=%v", k, err)
	}
}
