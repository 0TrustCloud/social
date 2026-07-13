package otrust

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"github.com/0TrustCloud/product_security"
	"net/url"
	"strings"
	"time"
)


func trustedProxyRequest(r *http.Request) bool {
	return product_security.TrustedProxyRequest(r, "OTRUST_TRUSTED_PROXIES")
}

type Config struct {
	AuthURL      string
	PublicOrigin string
	ClientID     string
	ClientSecret string
	RedirectURI  string
	ServiceName  string
}

type SessionStatus struct {
	Subject       string `json:"sub"`
	Valid         bool   `json:"valid"`
	DBSCBound     bool   `json:"dbsc_bound"`
	HardwareBound bool   `json:"hardware_bound"`
}

func (c Config) authURL() string {
	u := strings.TrimRight(strings.TrimSpace(c.AuthURL), "/")
	if u == "" {
		return "https://social.0trust.cloud"
	}
	return u
}

func (c Config) publicOrigin() string {
	u := strings.TrimRight(strings.TrimSpace(c.PublicOrigin), "/")
	if u == "" {
		return "https://0trust.social"
	}
	return u
}

func (c Config) serviceName() string {
	if strings.TrimSpace(c.ServiceName) != "" {
		return c.ServiceName
	}
	return "social"
}

func Mount(next http.Handler, cfg Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth/callback" {
			handleCallback(w, r, cfg)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (c Config) AuthEntryURL(returnTo string) string {
	entry := c.authURL() + "/auth"
	if strings.TrimSpace(returnTo) == "" {
		return entry
	}
	return entry + "?return_to=" + url.QueryEscape(returnTo)
}

func handleCallback(w http.ResponseWriter, r *http.Request, cfg Config) {
	code := r.URL.Query().Get("code")
	if code == "" {
		http.Redirect(w, r, cfg.AuthEntryURL(cfg.publicOrigin()+"/"), http.StatusSeeOther)
		return
	}

	tokenURL := cfg.authURL() + "/auth/token"
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", cfg.RedirectURI)
	form.Set("client_id", cfg.ClientID)
	form.Set("client_secret", cfg.ClientSecret)

	req, _ := http.NewRequest(http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		http.Error(w, "token exchange failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		http.Error(w, "token exchange rejected", resp.StatusCode)
		return
	}

	var tok struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
	}
	_ = json.Unmarshal(body, &tok)

	sessionVal := firstNonEmpty(tok.AccessToken, tok.IDToken, "ok")
	http.SetCookie(w, &http.Cookie{
		Name:     "session_id",
		Value:    sessionVal,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   86400,
	})

	dest := r.URL.Query().Get("return_to")
	if dest == "" {
		dest = "/"
	}
	if !strings.HasPrefix(dest, "/") {
		if u, err := url.Parse(dest); err == nil && u.Host == "" {
			dest = u.Path
		} else if !strings.HasPrefix(dest, cfg.publicOrigin()) {
			dest = "/"
		}
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func (c Config) SessionStatus(r *http.Request) (SessionStatus, int) {
	// Only trust mesh/0trust.services edge headers from loopback or OTRUST_TRUSTED_PROXIES.
	// Mesh / 0trust.services edge: only honor subject when DBSC was verified upstream
	// (X-0Trust-DBSC: bound set by requireDBSCSession on the access plane).
	if trustedProxyRequest(r) {
		if sub := strings.TrimSpace(r.Header.Get("X-0Trust-Subject")); sub != "" && r.Header.Get("X-0Trust-DBSC") == "bound" {
			return SessionStatus{
				Subject:       sub,
				Valid:         true,
				DBSCBound:     true,
				HardwareBound: true,
			}, http.StatusOK
		}
	}

	cookie, err := r.Cookie("session_id")
	if err != nil {
		return SessionStatus{}, http.StatusUnauthorized
	}

	req, err := http.NewRequest(http.MethodGet, c.authURL()+"/api/v1/idp/session", nil)
	if err != nil {
		return SessionStatus{}, http.StatusBadGateway
	}
	req.AddCookie(cookie)
	for _, h := range []string{"Sec-Session-Response", "Sec-Session-Challenge", "Sec-Session-Id"} {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return SessionStatus{}, http.StatusBadGateway
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return SessionStatus{}, resp.StatusCode
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var st SessionStatus
	if json.Unmarshal(body, &st) != nil {
		return SessionStatus{}, http.StatusBadGateway
	}
	return st, http.StatusOK
}

func (c Config) RequireSession(w http.ResponseWriter, r *http.Request) (string, bool) {
	st, code := c.SessionStatus(r)
	if code == http.StatusUnauthorized || !st.Valid {
		returnTo := c.publicOrigin() + r.URL.RequestURI()
		http.Redirect(w, r, c.AuthEntryURL(returnTo), http.StatusSeeOther)
		return "", false
	}
	if !st.DBSCBound && !st.HardwareBound {
		returnTo := c.publicOrigin() + r.URL.RequestURI()
		http.Redirect(w, r, c.authURL()+"/auth/login/begin?dbsc=required&return_to="+url.QueryEscape(returnTo), http.StatusFound)
		return "", false
	}
	subject := strings.TrimSpace(st.Subject)
	if subject == "" || len(subject) > 128 {
		subject = ""
	}
	if subject == "" {
		returnTo := c.publicOrigin() + r.URL.RequestURI()
		http.Redirect(w, r, c.AuthEntryURL(returnTo), http.StatusSeeOther)
		return "", false
	}
	return subject, true
}

// APISession is the JSON/API form of RequireSession — returns dbsc_required when
// the session is valid but not device-bound (0trust.services / VPN contract).
func (c Config) APISession(w http.ResponseWriter, r *http.Request) (string, bool) {
	st, code := c.SessionStatus(r)
	if code == http.StatusUnauthorized || !st.Valid {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
		return "", false
	}
	if !st.DBSCBound && !st.HardwareBound {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-0Trust-DBSC", "required")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"dbsc_required","message":"DBSC device-bound session required"}`))
		return "", false
	}
	subject := strings.TrimSpace(st.Subject)
	if subject == "" || len(subject) > 128 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
		return "", false
	}
	return subject, true
}

func sessionSubjectFromCookie(r *http.Request) string {
	if c, err := r.Cookie("session_id"); err == nil && c.Value != "" {
		user := strings.TrimPrefix(c.Value, "login_")
		user = strings.TrimPrefix(user, "reg_")
		if user != "" {
			return user
		}
	}
	return ""
}

func (c Config) authHost() string {
	u, _ := url.Parse(c.authURL())
	if u == nil || u.Host == "" {
		return "social.0trust.cloud"
	}
	h := u.Host
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}