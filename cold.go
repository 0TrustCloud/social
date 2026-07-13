package main

import (
	"log"
	"sort"
	"time"
)

type Archiver struct {
	Store *Store
	Blobs *BlobStore
	Cfg   Config
}

func (a *Archiver) Run(stop <-chan struct{}) {
	ticker := time.NewTicker(a.Cfg.ArchiveInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			a.runOnce()
		}
	}
}

func (a *Archiver) runOnce() {
	cutoff := time.Now().UTC().Add(-a.Cfg.ColdAfter)
	recs, err := a.Store.ListHotOlderThan(cutoff)
	if err != nil {
		log.Printf("[social] cold scan: %v", err)
		return
	}
	for _, rec := range recs {
		a.archiveRecord(rec)
	}

	hotBytes, err := a.Blobs.HotBytes()
	if err != nil {
		return
	}
	limit := a.Cfg.HotMaxMB * 1024 * 1024
	if hotBytes <= limit {
		return
	}
	allHot, err := a.Store.ListHot()
	if err != nil {
		return
	}
	sort.Slice(allHot, func(i, j int) bool {
		return allHot[i].LastAccess.Before(allHot[j].LastAccess)
	})
	for _, rec := range allHot {
		if hotBytes <= limit {
			break
		}
		a.archiveRecord(rec)
		hotBytes, _ = a.Blobs.HotBytes()
	}
}

func (a *Archiver) archiveRecord(rec ContentRecord) {
	data, err := a.Blobs.ReadAll(rec)
	if err != nil {
		log.Printf("[social] archive read %s: %v", rec.ID, err)
		return
	}
	chunks, err := a.Blobs.Archive(rec.ID, data)
	if err != nil {
		log.Printf("[social] archive write %s: %v", rec.ID, err)
		return
	}
	if err := a.Store.SetTier(rec.ID, TierCold, chunks); err != nil {
		log.Printf("[social] archive meta %s: %v", rec.ID, err)
		return
	}
	log.Printf("[social] archived %s (%s, %d bytes, %d chunks)", rec.ID, rec.Kind, rec.Size, chunks)
}