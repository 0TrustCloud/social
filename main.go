package main

import (
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/0TrustCloud/moderation"
	"github.com/0TrustCloud/orchid_log"
	"github.com/0TrustCloud/product_security"
	"github.com/0TrustCloud/social/otrust"
)

func main() {
	cfg := LoadConfig()
	ot := cfg.OTrust()
	orch := orchid_log.New(orchid_log.FromEnv("social"))
	orch.Start()
	orch.InstallLogBridge()

	if err := os.MkdirAll("data", 0o755); err != nil {
		log.Fatalf("data dir: %v", err)
	}
	if err := os.MkdirAll(cfg.BlobDir, 0o755); err != nil {
		log.Fatalf("blob dir: %v", err)
	}

	db, err := openDatabase(cfg.DBPath, cfg.WALPath)
	if err != nil {
		log.Fatalf("database init failed: %v", err)
	}
	defer db.Close()

	signingKey, err := loadSigningKey(cfg.SigningKeyPEM)
	if err != nil {
		log.Fatalf("signing key: %v", err)
	}

	attr, err := NewAttribution(db, "0trust.social", signingKey)
	if err != nil {
		log.Fatalf("attribution engine: %v", err)
	}

	blobs := NewBlobStore(db, cfg.BlobDir, cfg.ChunkBytes)
	app := &App{
		Config:        cfg,
		Store:         NewStore(db),
		Blobs:         blobs,
		Attribution:   attr,
		Bans:          moderation.NewBanStore(db, ModPageID),
		Audit:         moderation.NewAuditLog(db, ModPageID),
		// Chat/product media uploads: 5 per 20 minutes — nudge heavy media to williwaw.app.
		UploadLimiter: moderation.NewLimiter(5, 20*time.Minute),
	}

	stop := make(chan struct{})
	defer close(stop)
	archiver := &Archiver{Store: app.Store, Blobs: blobs, Cfg: cfg}
	go archiver.Run(stop)

	mux := http.NewServeMux()
	mux.HandleFunc("/_0trust/health", app.handleHealth)
	mux.HandleFunc("/api/v1/embed-policy", app.handleEmbedPolicy)
	mux.HandleFunc("/api/v1/content/upload", app.handleUpload)
	mux.HandleFunc("/api/v1/content/mine", app.handleMine)
	mux.HandleFunc("/c/", app.handleServe)
	app.mountModeration(mux)

	mux.HandleFunc("/api/v1/content/", func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/api/v1/content/")
		switch {
		case strings.HasSuffix(path, "/chain") && r.Method == http.MethodGet:
			app.handleChain(w, r)
		case strings.HasSuffix(path, "/share") && r.Method == http.MethodPost:
			app.handleShare(w, r)
		case !strings.Contains(path, "/") && r.Method == http.MethodGet:
			app.handleMeta(w, r)
		default:
			http.NotFound(w, r)
		}
	})

	// CDN must accept multi-MB media, product-proxy uploads (no browser Origin),
	// and cross-origin embedding of /c/{id} on defcon/bandy/williwaw/motionkb.
	extraOrigins := consumerOrigins(cfg)
	handler := product_security.Middleware(product_security.Options{
		PublicOrigin: cfg.PublicOrigin,
		ExtraOrigins: append(extraOrigins, envCSV("SOCIAL_ALLOWED_ORIGINS")...),
		// Product gateways proxy uploads/shares; skip CSRF for those S2S paths.
		ServerToServerPrefixes: []string{
			"/api/webhooks/",
			"/api/v1/content/upload",
			"/api/v1/content/",
		},
		// video max 64MB + multipart overhead
		MaxBodyBytes:              70 << 20,
		CrossOriginResourcePolicy: "cross-origin",
	}, otrust.Mount(mux, ot))
	// Authenticated CDN routes require DBSC (same gate as vpn.0trust.services / Shield).
	// Public content /c/{id} and embed-policy stay open for cross-product embeds.
	handler = product_security.DBSCMiddleware(product_security.DBSCOptions{
		SessionBase:   cfg.AuthURL,
		LoginBeginURL: strings.TrimRight(cfg.AuthURL, "/") + "/auth/login/begin",
		ProtectPrefixes: []string{
			"/api/v1/content/upload",
			"/api/v1/content/mine",
			"/moderate",
		},
		ExemptPrefixes: []string{
			"/auth", "/c/", "/api/v1/embed-policy", "/_0trust/",
		},
		GateAllWithSession: false,
	}, handler)
	log.Printf("[social] 0trust.social CDN on %s (hot disk + cold db; DBSC on uploads; 5/20m limit)", cfg.ListenAddr)
	orch.Boot(cfg.ListenAddr)
	server := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       5 * time.Minute,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

func consumerOrigins(cfg Config) []string {
	out := make([]string, 0, len(cfg.Consumers)*2)
	for _, c := range cfg.Consumers {
		d := strings.TrimSpace(c.Domain)
		if d == "" {
			continue
		}
		out = append(out, "https://"+d, "https://www."+d)
	}
	return out
}

func envCSV(key string) []string {
	var out []string
	for _, part := range strings.Split(os.Getenv(key), ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}