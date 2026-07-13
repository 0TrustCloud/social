package main

import (
	"os"
	"strings"
	"time"

	"github.com/0TrustCloud/moderation"
	"github.com/0TrustCloud/social/otrust"
)

// TrustedConsumer is a product allowed to embed and verify attributed content.
type TrustedConsumer struct {
	ID     string
	Domain string
}

var defaultConsumers = []TrustedConsumer{
	{ID: "motionkb", Domain: "motionkb.com"},
	{ID: "williwaw", Domain: "williwaw.app"},
	{ID: "defcon", Domain: "defcon.chat"},
	{ID: "bandy", Domain: "bandy.chat"},
}

type Config struct {
	ListenAddr       string
	PublicOrigin     string
	DBPath           string
	WALPath          string
	BlobDir          string
	SigningKeyPEM    string
	Media            MediaLimits
	ChunkBytes       int
	HotMaxMB         int64
	ColdAfter        time.Duration
	ArchiveInterval  time.Duration
	AuthURL          string
	ClientID         string
	ClientSecret     string
	RedirectURI      string
	Consumers        []TrustedConsumer
	Staff            moderation.Staff
}

func LoadConfig() Config {
	public := strings.TrimRight(envOr("SOCIAL_PUBLIC_URL", "https://0trust.social"), "/")
	auth := strings.TrimRight(envOr("SOCIAL_AUTH_URL", "https://social.0trust.cloud"), "/")
	redirect := os.Getenv("OTRUST_REDIRECT_URI")
	if redirect == "" {
		redirect = public + "/auth/callback"
	}
	return Config{
		ListenAddr:   envOr("SOCIAL_LISTEN", ":3085"),
		PublicOrigin: public,
		DBPath:       envOr("SOCIAL_DB", "data/social.db"),
		WALPath:      envOr("SOCIAL_WAL", "data/social.wal"),
		BlobDir:      envOr("SOCIAL_BLOB_DIR", "data/blobs"),
		SigningKeyPEM: strings.TrimSpace(os.Getenv("SOCIAL_SIGNING_KEY")),
		Media: MediaLimits{
			MaxImageMB: envInt64Or("SOCIAL_MAX_IMAGE_MB", 16),
			MaxAudioMB: envInt64Or("SOCIAL_MAX_AUDIO_MB", 32),
			MaxVideoMB: envInt64Or("SOCIAL_MAX_VIDEO_MB", 64),
		},
		ChunkBytes:      int(envInt64Or("SOCIAL_CHUNK_BYTES", 1<<20)),
		HotMaxMB:          envInt64Or("SOCIAL_HOT_MAX_MB", 512),
		ColdAfter:         time.Duration(envInt64Or("SOCIAL_COLD_AFTER_HOURS", 72)) * time.Hour,
		ArchiveInterval:   time.Duration(envInt64Or("SOCIAL_ARCHIVE_INTERVAL_MIN", 15)) * time.Minute,
		AuthURL:           auth,
		ClientID:          os.Getenv("OTRUST_CLIENT_ID"),
		ClientSecret:      os.Getenv("OTRUST_CLIENT_SECRET"),
		RedirectURI:       redirect,
		Consumers:         defaultConsumers,
		Staff:             moderation.ParseUsers("SOCIAL_MODERATOR_USERS"),
	}
}

func (c Config) IsModerator(user string) bool {
	return c.Staff.IsModerator(user)
}

func (c Config) OTrust() otrust.Config {
	return otrust.Config{
		AuthURL:      c.AuthURL,
		PublicOrigin: c.PublicOrigin,
		ClientID:     c.ClientID,
		ClientSecret: c.ClientSecret,
		RedirectURI:  c.RedirectURI,
		ServiceName:  "social",
	}
}

func (c Config) ConsumerByID(id string) (TrustedConsumer, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, consumer := range c.Consumers {
		if consumer.ID == id {
			return consumer, true
		}
	}
	return TrustedConsumer{}, false
}

func (c Config) IsTrustedReferer(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	for _, consumer := range c.Consumers {
		d := strings.ToLower(consumer.Domain)
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	if h, _ := publicHost(c.PublicOrigin); h != "" && (host == h || strings.HasSuffix(host, "."+h)) {
		return true
	}
	return false
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envInt64Or(key string, fallback int64) int64 {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := parseInt64(v); err == nil && n > 0 {
			return n
		}
	}
	return fallback
}