package main

import (
	"github.com/0TrustCloud/ultimate_db"
)

func openDatabase(dbPath, walPath string) (*ultimate_db.DB, error) {
	device, err := ultimate_db.NewOSFileDevice(dbPath)
	if err != nil {
		return nil, err
	}
	dm := ultimate_db.NewDiskManager(device)
	evictor := ultimate_db.NewLRUEvictionPolicy()
	metrics := ultimate_db.NewAtomicMetrics()
	bp := ultimate_db.NewBufferPool(dm, 1024, evictor, metrics)
	wal, err := ultimate_db.NewBatchingWAL(walPath)
	if err != nil {
		return nil, err
	}
	db := ultimate_db.NewDB(bp, wal, metrics)
	if err := ultimate_db.PerformRecovery(db, walPath); err != nil {
		return nil, err
	}
	return db, nil
}