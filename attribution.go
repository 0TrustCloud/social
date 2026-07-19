package main

import (
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"

	securedataformat "github.com/0TrustCloud/secure_data_format"
	"github.com/0TrustCloud/ultimate_db"
)

// ChainLink is one SDF state transition in a content's provenance chain.
type ChainLink struct {
	Nonce         uint64 `json:"nonce"`
	Method        string `json:"method"`
	Caller        string `json:"caller"`
	ParentJTI     string `json:"parent_jti,omitempty"`
	Via           string `json:"via,omitempty"`
	StateRootHash string `json:"state_root_hash,omitempty"`
	Token         string `json:"token"`
}

// Attribution records provenance for hosted content via SDF state transitions.
type Attribution struct {
	engine *securedataformat.SecureDataEngine
	store  ultimate_db.KVStore
	mu     sync.Mutex
	nonces map[string]uint64
}

func NewAttribution(db *ultimate_db.DB, issuer string, signingKey *rsa.PrivateKey) (*Attribution, error) {
	store := ultimate_db.NewBTreeKVStore(db)
	lockMgr := ultimate_db.New2PLLockManager()
	engine, err := securedataformat.New(store, lockMgr, issuer, signingKey)
	if err != nil {
		return nil, err
	}
	return &Attribution{
		engine: engine,
		store:  store,
		nonces: make(map[string]uint64),
	}, nil
}

func contentTarget(id string) string {
	return "content:" + strings.TrimSpace(id)
}

func (a *Attribution) nextNonce(contentID string) uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := a.nonces[contentID]
	a.nonces[contentID] = n + 1
	return n
}

// Originate mints the root attribution link when content is first uploaded.
func (a *Attribution) Originate(contentID, caller, mime string, size int64, hash string) (ChainLink, error) {
	script := fmt.Sprintf(`content:origin(
		mime("%s")
		hash("%s")
		size("%d")
	)`, mime, hash, size)
	tx := securedataformat.DataInvocation{
		TargetAddress: contentTarget(contentID),
		Caller:        caller,
		Nonce:         a.nextNonce(contentID),
		Method:        "ORIGINATE",
		Profile:       securedataformat.ProfileStructuredLog,
		Args: map[string]interface{}{
			"content_id": contentID,
			"mime":       mime,
			"size":       size,
			"hash":       hash,
		},
	}
	token, err := a.engine.CompileSecureData(script, tx)
	if err != nil {
		return ChainLink{}, err
	}
	return ChainLink{
		Nonce:  tx.Nonce,
		Method: tx.Method,
		Caller: caller,
		Token:  token,
	}, nil
}

// PutVersion mints an SDF link for a new S3 object version (MVCC write).
// objectID is "bucket/key"; versionID is the immutable revision id (usually content hash).
func (a *Attribution) PutVersion(objectID, caller, mime string, size int64, hash, versionID, parentJTI string) (ChainLink, error) {
	script := fmt.Sprintf(`object:put(
		mime("%s")
		hash("%s")
		size("%d")
		version("%s")
	)`, mime, hash, size, versionID)
	args := map[string]interface{}{
		"object_id":  objectID,
		"mime":       mime,
		"size":       size,
		"hash":       hash,
		"version_id": versionID,
	}
	if parentJTI = strings.TrimSpace(parentJTI); parentJTI != "" {
		args["parent_jti"] = parentJTI
	}
	tx := securedataformat.DataInvocation{
		TargetAddress: objectTarget(objectID),
		Caller:        caller,
		Nonce:         a.nextNonce(objectID),
		Method:        "PUT",
		Profile:       securedataformat.ProfileStructuredLog,
		Args:          args,
	}
	token, err := a.engine.CompileSecureData(script, tx)
	if err != nil {
		return ChainLink{}, err
	}
	return ChainLink{
		Nonce:     tx.Nonce,
		Method:    tx.Method,
		Caller:    caller,
		ParentJTI: parentJTI,
		Token:     token,
	}, nil
}

// DeleteVersion mints a tombstone attribution link for an S3 object delete.
func (a *Attribution) DeleteVersion(objectID, caller, versionID, parentJTI string) (ChainLink, error) {
	script := fmt.Sprintf(`object:delete(
		version("%s")
	)`, versionID)
	args := map[string]interface{}{
		"object_id":  objectID,
		"version_id": versionID,
	}
	if parentJTI = strings.TrimSpace(parentJTI); parentJTI != "" {
		args["parent_jti"] = parentJTI
	}
	tx := securedataformat.DataInvocation{
		TargetAddress: objectTarget(objectID),
		Caller:        caller,
		Nonce:         a.nextNonce(objectID),
		Method:        "DELETE",
		Profile:       securedataformat.ProfileStructuredLog,
		Args:          args,
	}
	token, err := a.engine.CompileSecureData(script, tx)
	if err != nil {
		return ChainLink{}, err
	}
	return ChainLink{
		Nonce:     tx.Nonce,
		Method:    tx.Method,
		Caller:    caller,
		ParentJTI: parentJTI,
		Token:     token,
	}, nil
}

func objectTarget(id string) string {
	return "object:" + strings.TrimSpace(id)
}

// Share appends a child link when content is embedded in a trusted consumer.
func (a *Attribution) Share(contentID, caller, parentJTI, via string) (ChainLink, error) {
	parentJTI = strings.TrimSpace(parentJTI)
	if parentJTI == "" {
		return ChainLink{}, fmt.Errorf("share requires parent attribution token")
	}
	script := fmt.Sprintf(`content:share(
		parent_jti("%s")
		via("%s")
	)`, parentJTI, via)
	tx := securedataformat.DataInvocation{
		TargetAddress: contentTarget(contentID),
		Caller:        caller,
		Nonce:         a.nextNonce(contentID),
		Method:        "SHARE",
		Profile:       securedataformat.ProfileStructuredLog,
		Args: map[string]interface{}{
			"content_id": contentID,
			"parent_jti": parentJTI,
			"via":        via,
		},
	}
	token, err := a.engine.CompileSecureData(script, tx)
	if err != nil {
		return ChainLink{}, err
	}
	return ChainLink{
		Nonce:     tx.Nonce,
		Method:    tx.Method,
		Caller:    caller,
		ParentJTI: parentJTI,
		Via:       via,
		Token:     token,
	}, nil
}

// Chain returns every ledger entry for a content object, oldest first.
func (a *Attribution) Chain(contentID string) ([]ChainLink, error) {
	target := contentTarget(contentID)
	prefix := []byte(fmt.Sprintf("transaction_ledger:log:%s:", target))
	txn := a.store.Begin()
	it := a.store.NewIterator(txn, prefix)
	defer it.Close()

	var links []ChainLink
	for {
		key, raw, err := it.Next()
		if err == io.EOF {
			break
		}
		if err != nil || len(raw) == 0 {
			continue
		}
		_ = key
		var ledger map[string]interface{}
		if json.Unmarshal(raw, &ledger) != nil {
			continue
		}
		link := ChainLink{
			Method:        stringVal(ledger, "method"),
			Caller:        stringVal(ledger, "caller"),
			StateRootHash: stringVal(ledger, "state_root_hash"),
		}
		if n, ok := ledger["nonce"].(float64); ok {
			link.Nonce = uint64(n)
		}
		links = append(links, link)
	}
	sortChainLinks(links)
	return links, nil
}

func stringVal(m map[string]interface{}, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

func sortChainLinks(links []ChainLink) {
	for i := 1; i < len(links); i++ {
		for j := i; j > 0 && links[j].Nonce < links[j-1].Nonce; j-- {
			links[j], links[j-1] = links[j-1], links[j]
		}
	}
}