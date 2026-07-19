package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/0TrustCloud/moderation"
	"github.com/0TrustCloud/searchindex"
)

type App struct {
	Config        Config
	Store         *Store
	Blobs         *BlobStore
	S3            *S3Store
	Attribution   *Attribution
	Bans          *moderation.BanStore
	Audit         *moderation.AuditLog
	UploadLimiter *moderation.Limiter
	Search        *searchindex.Client
}

func (app *App) handleHealth(w http.ResponseWriter, _ *http.Request) {
	hotBytes, _ := app.Blobs.HotBytes()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"service":     "0trust.social",
		"role":        "content-delivery-node",
		"ns":          []string{"ns.0trust.cloud", "ns.0trust.services", "ns.0trust.social"},
		"hot_bytes":   hotBytes,
		"cold_tier":   "ultimate_db",
		"media_kinds": []string{"image", "audio", "video"},
		"s3": map[string]interface{}{
			"style":       "path",
			"versioning":  "mvcc",
			"attribution": "sdf",
			"prefix":      "/s3/{bucket}/{key}",
		},
	})
}

func (app *App) handleUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Uploads are API clients (product proxy / fetch) — require DBSC explicitly.
	user, ok := app.Config.OTrust().APISession(w, r)
	if !ok {
		return
	}
	if app.Bans.IsBanned(user) {
		http.Error(w, "account suspended", http.StatusForbidden)
		return
	}
	if app.UploadLimiter != nil && !app.UploadLimiter.Allow(user) {
		writeUploadRateLimit(w, app.Config)
		return
	}

	data, mime, title, err := app.readUpload(w, r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	kind, allowed := classifyMIME(mime)
	if !allowed {
		http.Error(w, "unsupported media type", http.StatusUnsupportedMediaType)
		return
	}
	maxBytes := app.Config.Media.MaxBytes(kind)
	if int64(len(data)) > maxBytes {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"error":        "payload_too_large",
			"message":      "File is too large for " + string(kind) + " (max " + formatMB(maxBytes) + "). Post on williwaw.app and share the link in chat instead.",
			"kind":         string(kind),
			"max_bytes":    maxBytes,
			"williwaw_url": "https://williwaw.app",
		})
		return
	}

	id := contentAddress(data)
	if rec, exists, _ := app.Store.Get(id); exists {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(uploadResponse(rec, app.Config.PublicOrigin))
		return
	}

	if err := app.Blobs.PutHot(id, data); err != nil {
		http.Error(w, "storage error", http.StatusInternalServerError)
		return
	}

	link, err := app.Attribution.Originate(id, user, mime, int64(len(data)), id)
	if err != nil {
		http.Error(w, "attribution failed", http.StatusInternalServerError)
		return
	}

	now := time.Now().UTC()
	rec := ContentRecord{
		ID:         id,
		MIME:       mime,
		Kind:       kind,
		Title:      title,
		Size:       int64(len(data)),
		Hash:       id,
		Originator: user,
		Tier:       TierHot,
		CreatedAt:  now,
		LastAccess: now,
		Chain:      []ChainLink{link},
	}
	if err := app.Store.Put(rec); err != nil {
		http.Error(w, "metadata error", http.StatusInternalServerError)
		return
	}
	app.syncContentSearch(rec)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(uploadResponse(rec, app.Config.PublicOrigin))
}

// writeUploadRateLimit returns 429 with a williwaw.app nudge. Chat is for light
// sharing; long-form media belongs on williwaw with a link pasted back into chat.
func writeUploadRateLimit(w http.ResponseWriter, _ Config) {
	msg := "Upload limit reached (5 per 20 minutes). Post on williwaw.app instead, then share the link in chat."
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Retry-After", "1200")
	w.WriteHeader(http.StatusTooManyRequests)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error":        "rate_limit",
		"message":      msg,
		"limit":        5,
		"window_min":   20,
		"williwaw_url": "https://williwaw.app",
		"hint":         "Create a post or upload media on williwaw.app, then paste the thread/post link into chat.",
	})
}

func formatMB(n int64) string {
	if n <= 0 {
		return "0MB"
	}
	mb := n / (1024 * 1024)
	if mb < 1 {
		return "1MB"
	}
	return fmt.Sprintf("%dMB", mb)
}

func (app *App) readUpload(w http.ResponseWriter, r *http.Request) ([]byte, string, string, error) {
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "multipart/form-data") {
		maxVideo := app.Config.Media.MaxBytes(KindVideo)
		if err := r.ParseMultipartForm(maxVideo); err != nil {
			return nil, "", "", err
		}
		file, header, err := r.FormFile("file")
		if err != nil {
			return nil, "", "", err
		}
		defer file.Close()
		data, err := io.ReadAll(file)
		if err != nil {
			return nil, "", "", err
		}
		mime := detectMIME(data, header.Header.Get("Content-Type"))
		title := strings.TrimSpace(r.FormValue("title"))
		if title == "" {
			title = strings.TrimSpace(header.Filename)
		}
		return data, mime, title, nil
	}

	kindLimit := app.Config.Media.MaxBytes(KindVideo)
	r.Body = http.MaxBytesReader(w, r.Body, kindLimit)
	defer r.Body.Close()
	data, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, "", "", err
	}
	if len(data) == 0 {
		return nil, "", "", errEmptyUpload
	}
	mime := detectMIME(data, r.Header.Get("Content-Type"))
	title := strings.TrimSpace(r.Header.Get("X-0Trust-Title"))
	return data, mime, title, nil
}

var errEmptyUpload = errString("empty body")

type errString string

func (e errString) Error() string { return string(e) }

func uploadResponse(rec ContentRecord, origin string) map[string]interface{} {
	origin = strings.TrimRight(origin, "/")
	var token string
	if len(rec.Chain) > 0 {
		token = rec.Chain[0].Token
	}
	return map[string]interface{}{
		"id":          rec.ID,
		"kind":        rec.Kind,
		"mime":        rec.MIME,
		"title":       rec.Title,
		"size":        rec.Size,
		"tier":        rec.Tier,
		"originator":  rec.Originator,
		"url":         origin + "/c/" + rec.ID,
		"attribution": token,
		"verify":      origin + "/api/v1/content/" + rec.ID + "/chain",
	}
}

func (app *App) handleServe(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/c/")
	id = strings.Trim(id, "/")
	if id == "" {
		http.NotFound(w, r)
		return
	}
	rec, ok, err := app.Store.Get(id)
	if err != nil || !ok {
		http.NotFound(w, r)
		return
	}
	if rec.Status == moderation.StatusHidden || rec.Status == moderation.StatusRejected {
		http.NotFound(w, r)
		return
	}
	_ = app.Store.Touch(id)

	setContentHeaders(w, rec, app.Config.PublicOrigin)

	if rng, hasRange, err := parseRangeHeader(r.Header.Get("Range"), rec.Size); err != nil {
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
	w.Write(data)
}

func setContentHeaders(w http.ResponseWriter, rec ContentRecord, origin string) {
	w.Header().Set("Content-Type", rec.MIME)
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Header().Set("X-0Trust-Content-ID", rec.ID)
	w.Header().Set("X-0Trust-Kind", string(rec.Kind))
	w.Header().Set("X-0Trust-Tier", string(rec.Tier))
	w.Header().Set("X-0Trust-Originator", rec.Originator)
	if len(rec.Chain) > 0 {
		w.Header().Set("X-0Trust-Attribution", rec.Chain[0].Token)
	}
	w.Header().Set("X-0Trust-Verify", strings.TrimRight(origin, "/")+"/api/v1/content/"+rec.ID+"/chain")
}

func (app *App) handleMeta(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/content/")
	id = strings.Trim(id, "/")
	if id == "" || strings.Contains(id, "/") {
		http.Error(w, "missing id", http.StatusBadRequest)
		return
	}
	rec, ok, err := app.Store.Get(id)
	if err != nil || !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(uploadResponse(rec, app.Config.PublicOrigin))
}

func (app *App) handleChain(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/content/")
	id = strings.TrimSuffix(id, "/chain")
	id = strings.Trim(id, "/")
	if id == "" {
		http.Error(w, "missing id", http.StatusBadRequest)
		return
	}
	rec, ok, err := app.Store.Get(id)
	if err != nil || !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"id":         rec.ID,
		"kind":       rec.Kind,
		"originator": rec.Originator,
		"hash":       rec.Hash,
		"tier":       rec.Tier,
		"chunks":     rec.Chunks,
		"chain":      rec.Chain,
	})
}

func (app *App) handleMine(w http.ResponseWriter, r *http.Request) {
	user, ok := app.Config.OTrust().RequireSession(w, r)
	if !ok {
		return
	}
	recs, err := app.Store.ListByOriginator(user, 100)
	if err != nil {
		http.Error(w, "list failed", http.StatusInternalServerError)
		return
	}
	origin := strings.TrimRight(app.Config.PublicOrigin, "/")
	items := make([]map[string]interface{}, 0, len(recs))
	for _, rec := range recs {
		items = append(items, uploadResponse(rec, origin))
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{"items": items})
}

type shareRequest struct {
	ParentToken string `json:"parent_token"`
	Via         string `json:"via"`
}

func (app *App) handleShare(w http.ResponseWriter, r *http.Request) {
	user, ok := app.Config.OTrust().RequireSession(w, r)
	if !ok {
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/content/")
	id = strings.TrimSuffix(id, "/share")
	id = strings.Trim(id, "/")
	if id == "" {
		http.Error(w, "missing id", http.StatusBadRequest)
		return
	}

	var req shareRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	via := strings.TrimSpace(req.Via)
	if via == "" {
		via = strings.TrimSpace(r.Header.Get("X-0Trust-Consumer"))
	}
	if via == "" {
		http.Error(w, "via consumer required", http.StatusBadRequest)
		return
	}
	if _, trusted := app.Config.ConsumerByID(via); !trusted {
		http.Error(w, "untrusted consumer", http.StatusForbidden)
		return
	}

	rec, exists, err := app.Store.Get(id)
	if err != nil || !exists {
		http.NotFound(w, r)
		return
	}

	parentJTI := extractJTI(req.ParentToken)
	if parentJTI == "" && len(rec.Chain) > 0 {
		parentJTI = extractJTI(rec.Chain[0].Token)
	}
	link, err := app.Attribution.Share(id, user, parentJTI, via)
	if err != nil {
		http.Error(w, "share attribution failed", http.StatusBadRequest)
		return
	}
	if err := app.Store.AppendChain(id, link); err != nil {
		http.Error(w, "metadata error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"id":          id,
		"attribution": link.Token,
		"via":         via,
		"url":         app.Config.PublicOrigin + "/c/" + id + "?a=" + link.Token,
	})
}

func (app *App) handleEmbedPolicy(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	consumers := make([]map[string]string, 0, len(app.Config.Consumers))
	for _, c := range app.Config.Consumers {
		consumers = append(consumers, map[string]string{"id": c.ID, "domain": c.Domain})
	}
	json.NewEncoder(w).Encode(map[string]interface{}{
		"public_origin": app.Config.PublicOrigin,
		"ns_hosts":      []string{"ns.0trust.cloud", "ns.0trust.services", "ns.0trust.social"},
		"consumers":     consumers,
		"media": map[string]interface{}{
			"image": map[string]interface{}{"max_mb": app.Config.Media.MaxImageMB, "mime": "image/*"},
			"audio": map[string]interface{}{"max_mb": app.Config.Media.MaxAudioMB, "mime": "audio/*"},
			"video": map[string]interface{}{"max_mb": app.Config.Media.MaxVideoMB, "mime": []string{"video/mp4", "video/webm"}},
		},
		"upload_limit": map[string]interface{}{
			"max":          5,
			"window_min":   20,
			"williwaw_url": "https://williwaw.app",
			"nudge":        "Prefer williwaw.app for posts & media, then share the link in chat.",
		},
		"storage": map[string]interface{}{
			"hot":         "filesystem",
			"cold":        "ultimate_db_chunks",
			"hot_max_mb":  app.Config.HotMaxMB,
			"cold_after":  app.Config.ColdAfter.String(),
			"chunk_bytes": app.Config.ChunkBytes,
			"s3_mvcc":     "ultimate_db slotted MVCC + content-addressed blobs",
		},
		"attribution": "sdf-chain",
		"endpoints": map[string]string{
			"upload":          "POST /api/v1/content/upload",
			"serve":           "GET /c/{id}",
			"share":           "POST /api/v1/content/{id}/share",
			"chain":           "GET /api/v1/content/{id}/chain",
			"mine":            "GET /api/v1/content/mine",
			"s3_put":          "PUT /s3/{bucket}/{key}",
			"s3_get":          "GET /s3/{bucket}/{key}",
			"s3_head":         "HEAD /s3/{bucket}/{key}",
			"s3_delete":       "DELETE /s3/{bucket}/{key}",
			"s3_list":         "GET /s3/{bucket}?prefix=&max-keys=",
			"s3_versions":     "GET /s3/{bucket}/{key}?versions=1",
			"s3_get_version":  "GET /s3/{bucket}/{key}?versionId=",
		},
	})
}