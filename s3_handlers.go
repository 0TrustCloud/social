package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// mountS3 registers path-style S3-compatible routes on the social CDN.
//
//	PUT    /s3/{bucket}/{key}              PutObject (new MVCC version + SDF attribution)
//	GET    /s3/{bucket}/{key}              GetObject (latest, or ?versionId=)
//	HEAD   /s3/{bucket}/{key}              HeadObject
//	DELETE /s3/{bucket}/{key}              DeleteObject (tombstone version)
//	GET    /s3/{bucket}                    ListObjectsV2 (?prefix=&max-keys=)
//	GET    /s3/{bucket}/{key}?versions=1   ListObjectVersions
func (app *App) mountS3(mux *http.ServeMux) {
	mux.HandleFunc("/s3/", app.handleS3)
}

func (app *App) handleS3(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/s3/")
	path = strings.Trim(path, "/")
	if path == "" {
		http.Error(w, "bucket required", http.StatusBadRequest)
		return
	}

	parts := strings.SplitN(path, "/", 2)
	bucket, err := normalizeBucket(parts[0])
	if err != nil {
		http.Error(w, "invalid bucket", http.StatusBadRequest)
		return
	}

	// Bucket-level: list objects
	if len(parts) == 1 || parts[1] == "" {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		app.s3ListObjects(w, r, bucket)
		return
	}

	key, err := normalizeObjectKey(parts[1])
	if err != nil {
		http.Error(w, "invalid key", http.StatusBadRequest)
		return
	}

	// List versions for key
	if r.Method == http.MethodGet && (r.URL.Query().Get("versions") == "1" || r.URL.Query().Get("list-type") == "versions") {
		app.s3ListVersions(w, r, bucket, key)
		return
	}

	switch r.Method {
	case http.MethodPut:
		app.s3PutObject(w, r, bucket, key)
	case http.MethodGet:
		app.s3GetObject(w, r, bucket, key)
	case http.MethodHead:
		app.s3HeadObject(w, r, bucket, key)
	case http.MethodDelete:
		app.s3DeleteObject(w, r, bucket, key)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (app *App) s3PutObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	user, ok := app.Config.OTrust().APISession(w, r)
	if !ok {
		return
	}
	if app.Bans.IsBanned(user) {
		http.Error(w, "account suspended", http.StatusForbidden)
		return
	}
	// Hub barge images (tunneltug-hub) are large single-binary OCI layers — skip chat upload rate limits.
	isHubBucket := strings.EqualFold(strings.TrimSpace(bucket), "tunneltug-hub")
	if !isHubBucket && app.UploadLimiter != nil && !app.UploadLimiter.Allow(user) {
		writeUploadRateLimit(w, app.Config)
		return
	}

	// Media uploads cap at video max; OCI barge layers need headroom (~80–100 MiB).
	maxBytes := app.Config.Media.MaxBytes(KindVideo)
	if isHubBucket {
		maxBytes = 128 << 20
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	defer r.Body.Close()
	data, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read body failed", http.StatusBadRequest)
		return
	}
	if len(data) == 0 {
		http.Error(w, "empty body", http.StatusBadRequest)
		return
	}

	mime := detectMIME(data, r.Header.Get("Content-Type"))
	hash := contentAddress(data)
	versionID := hash

	// Dedup blob bytes (content-addressed hot store).
	if !app.Blobs.HotExists(hash) {
		if err := app.Blobs.PutHot(hash, data); err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
	}

	// Hub OCI path: skip media content catalog + SDF JWT attribution (size/noise).
	// Metadata lives in ultimate_keystore (B-tree).
	var link ChainLink
	if !isHubBucket {
		if _, exists, _ := app.Store.Get(hash); !exists {
			now := time.Now().UTC()
			_ = app.Store.Put(ContentRecord{
				ID:         hash,
				MIME:       mime,
				Kind:       mediaKindOrOther(mime),
				Size:       int64(len(data)),
				Hash:       hash,
				Originator: user,
				Tier:       TierHot,
				CreatedAt:  now,
				LastAccess: now,
			})
		}
		oid := objectID(bucket, key)
		var parentJTI string
		if prev, ok, _ := app.S3.GetLatest(bucket, key); ok && len(prev.Chain) > 0 {
			parentJTI = extractJTI(prev.Chain[len(prev.Chain)-1].Token)
		}
		var err error
		link, err = app.Attribution.PutVersion(oid, user, mime, int64(len(data)), hash, versionID, parentJTI)
		if err != nil {
			http.Error(w, "attribution failed", http.StatusInternalServerError)
			return
		}
	}

	ver := ObjectVersion{
		Bucket:      bucket,
		Key:         key,
		VersionID:   versionID,
		ContentHash: hash,
		MIME:        mime,
		Size:        int64(len(data)),
		ETag:        hash,
		Owner:       user,
		CreatedAt:   time.Now().UTC(),
		IsLatest:    true,
	}
	if !isHubBucket && link.Token != "" {
		ver.Chain = []ChainLink{link}
	}
	if err := app.S3.PutVersion(ver); err != nil {
		log.Printf("[social] s3 PutVersion %s/%s: %v", bucket, key, err)
		http.Error(w, "metadata error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ETag", `"`+hash+`"`)
	w.Header().Set("x-amz-version-id", versionID)
	w.Header().Set("X-0Trust-Attribution", link.Token)
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(s3ObjectResponse(ver, app.Config.PublicOrigin))
}

func (app *App) s3GetObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	versionID := strings.TrimSpace(r.URL.Query().Get("versionId"))
	if versionID == "" {
		versionID = strings.TrimSpace(r.Header.Get("x-amz-version-id"))
	}
	ver, ok, err := app.S3.GetVersion(bucket, key, versionID)
	if err != nil || !ok || ver.Deleted {
		http.NotFound(w, r)
		return
	}

	// Prefer content record when present (tier awareness).
	rec := ContentRecord{ID: ver.ContentHash, Size: ver.Size, Tier: TierHot, MIME: ver.MIME}
	if cr, exists, _ := app.Store.Get(ver.ContentHash); exists {
		rec = cr
		_ = app.Store.Touch(ver.ContentHash)
	}

	setS3Headers(w, ver, app.Config.PublicOrigin)

	if rng, hasRange, err := parseRangeHeader(r.Header.Get("Range"), ver.Size); err != nil {
		http.Error(w, "invalid range", http.StatusRequestedRangeNotSatisfiable)
		return
	} else if hasRange {
		data, total, err := app.Blobs.ReadRange(rec, rng.start, rng.end)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		writeRangeResponse(w, rec, data, total, rng)
		return
	}

	data, err := app.Blobs.ReadAll(rec)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (app *App) s3HeadObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	versionID := strings.TrimSpace(r.URL.Query().Get("versionId"))
	ver, ok, err := app.S3.GetVersion(bucket, key, versionID)
	if err != nil || !ok || ver.Deleted {
		http.NotFound(w, r)
		return
	}
	setS3Headers(w, ver, app.Config.PublicOrigin)
	w.WriteHeader(http.StatusOK)
}

func (app *App) s3DeleteObject(w http.ResponseWriter, r *http.Request, bucket, key string) {
	user, ok := app.Config.OTrust().APISession(w, r)
	if !ok {
		return
	}

	prev, exists, err := app.S3.GetLatest(bucket, key)
	if err != nil || !exists || prev.Deleted {
		http.NotFound(w, r)
		return
	}
	if prev.Owner != user && !app.Config.IsModerator(user) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	var parentJTI string
	if len(prev.Chain) > 0 {
		parentJTI = extractJTI(prev.Chain[len(prev.Chain)-1].Token)
	}
	// Tombstone version id is unique per delete event.
	versionID := "del-" + contentAddress([]byte(bucket+"/"+key+"/"+strconv.FormatInt(time.Now().UnixNano(), 10)+user))
	link, err := app.Attribution.DeleteVersion(objectID(bucket, key), user, versionID, parentJTI)
	if err != nil {
		http.Error(w, "attribution failed", http.StatusInternalServerError)
		return
	}

	ver := ObjectVersion{
		Bucket:      bucket,
		Key:         key,
		VersionID:   versionID,
		ContentHash: prev.ContentHash,
		MIME:        prev.MIME,
		Size:        0,
		ETag:        prev.ETag,
		Owner:       user,
		Deleted:     true,
		IsLatest:    true,
		CreatedAt:   time.Now().UTC(),
		Chain:       []ChainLink{link},
	}
	if err := app.S3.PutVersion(ver); err != nil {
		http.Error(w, "metadata error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("x-amz-version-id", versionID)
	w.Header().Set("x-amz-delete-marker", "true")
	w.Header().Set("X-0Trust-Attribution", link.Token)
	w.WriteHeader(http.StatusNoContent)
}

func (app *App) s3ListObjects(w http.ResponseWriter, r *http.Request, bucket string) {
	prefix := r.URL.Query().Get("prefix")
	limit, _ := strconv.Atoi(r.URL.Query().Get("max-keys"))
	if limit <= 0 {
		limit = 1000
	}
	items, err := app.S3.ListObjects(bucket, prefix, limit)
	if err != nil {
		http.Error(w, "list failed", http.StatusInternalServerError)
		return
	}
	origin := strings.TrimRight(app.Config.PublicOrigin, "/")
	contents := make([]map[string]interface{}, 0, len(items))
	for _, it := range items {
		contents = append(contents, map[string]interface{}{
			"key":           it.Key,
			"size":          it.Size,
			"etag":          it.ETag,
			"last_modified": it.CreatedAt,
			"version_id":    it.VersionID,
			"owner":         it.Owner,
			"url":           origin + "/s3/" + it.Bucket + "/" + it.Key,
		})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"name":        bucket,
		"prefix":      prefix,
		"max_keys":    limit,
		"key_count":   len(contents),
		"contents":    contents,
		"attribution": "sdf-mvcc",
		"storage":     "ultimate_db_mvcc + content_addressed_blobs",
	})
}

func (app *App) s3ListVersions(w http.ResponseWriter, r *http.Request, bucket, key string) {
	vers, err := app.S3.ListVersions(bucket, key)
	if err != nil {
		http.Error(w, "list failed", http.StatusInternalServerError)
		return
	}
	origin := strings.TrimRight(app.Config.PublicOrigin, "/")
	out := make([]map[string]interface{}, 0, len(vers))
	for _, v := range vers {
		item := map[string]interface{}{
			"version_id":    v.VersionID,
			"is_latest":     v.IsLatest,
			"deleted":       v.Deleted,
			"size":          v.Size,
			"etag":          v.ETag,
			"mime":          v.MIME,
			"owner":         v.Owner,
			"last_modified": v.CreatedAt,
			"content_hash":  v.ContentHash,
		}
		if !v.Deleted {
			item["url"] = origin + "/s3/" + bucket + "/" + key + "?versionId=" + v.VersionID
		}
		if len(v.Chain) > 0 {
			item["attribution"] = v.Chain[len(v.Chain)-1].Token
		}
		out = append(out, item)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"bucket":   bucket,
		"key":      key,
		"versions": out,
	})
}

func setS3Headers(w http.ResponseWriter, ver ObjectVersion, origin string) {
	w.Header().Set("Content-Type", ver.MIME)
	w.Header().Set("Content-Length", strconv.FormatInt(ver.Size, 10))
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("ETag", `"`+ver.ETag+`"`)
	w.Header().Set("x-amz-version-id", ver.VersionID)
	w.Header().Set("X-0Trust-Bucket", ver.Bucket)
	w.Header().Set("X-0Trust-Key", ver.Key)
	w.Header().Set("X-0Trust-Content-Hash", ver.ContentHash)
	w.Header().Set("X-0Trust-Owner", ver.Owner)
	if len(ver.Chain) > 0 {
		w.Header().Set("X-0Trust-Attribution", ver.Chain[len(ver.Chain)-1].Token)
	}
	w.Header().Set("X-0Trust-Verify", strings.TrimRight(origin, "/")+"/s3/"+ver.Bucket+"/"+ver.Key+"?versions=1")
	w.Header().Set("Cache-Control", "private, max-age=60")
}

func s3ObjectResponse(ver ObjectVersion, origin string) map[string]interface{} {
	origin = strings.TrimRight(origin, "/")
	var token string
	if len(ver.Chain) > 0 {
		token = ver.Chain[len(ver.Chain)-1].Token
	}
	return map[string]interface{}{
		"bucket":       ver.Bucket,
		"key":          ver.Key,
		"version_id":   ver.VersionID,
		"etag":         ver.ETag,
		"size":         ver.Size,
		"mime":         ver.MIME,
		"owner":        ver.Owner,
		"content_hash": ver.ContentHash,
		"url":          origin + "/s3/" + ver.Bucket + "/" + ver.Key,
		"version_url":  origin + "/s3/" + ver.Bucket + "/" + ver.Key + "?versionId=" + ver.VersionID,
		"attribution":  token,
		"versions":     origin + "/s3/" + ver.Bucket + "/" + ver.Key + "?versions=1",
	}
}

func mediaKindOrOther(mime string) MediaKind {
	if kind, ok := classifyMIME(mime); ok {
		return kind
	}
	return KindImage // default for archival limits; raw S3 may store any bytes
}
