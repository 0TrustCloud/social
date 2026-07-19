package main

import (
	"fmt"
	"html"
	"net/http"
	"strings"

	"github.com/0TrustCloud/moderation"
)

func (app *App) mountModeration(mux *http.ServeMux) {
	mux.HandleFunc("/moderate", app.handleModeratePage)
	mux.HandleFunc("/moderate/ban", app.handleModBan)
	mux.HandleFunc("/moderate/unban", app.handleModUnban)
	mux.HandleFunc("/moderate/content/hide", app.handleModHideContent)
	mux.HandleFunc("/moderate/content/restore", app.handleModRestoreContent)
}

func (app *App) requireModerator(w http.ResponseWriter, r *http.Request) (string, bool) {
	user, ok := app.Config.OTrust().RequireSession(w, r)
	if !ok {
		return "", false
	}
	if !app.Config.IsModerator(user) {
		http.Error(w, "moderator access required", http.StatusForbidden)
		return "", false
	}
	return user, true
}

func (app *App) handleModeratePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if _, ok := app.requireModerator(w, r); !ok {
		return
	}
	recs, _ := app.Store.ListRecent(30)
	bans := app.Bans.ListBannedUsers()
	audit := app.Audit.Recent(20)

	var b strings.Builder
	b.WriteString("<!DOCTYPE html><html><head><meta charset=utf-8><title>0trust.social moderation</title>")
	b.WriteString("<style>body{font-family:system-ui;background:#111;color:#eee;margin:24px;max-width:960px}")
	b.WriteString("table{width:100%;border-collapse:collapse}td,th{border-bottom:1px solid #333;padding:8px;text-align:left}")
	b.WriteString(".btn{background:#333;color:#fff;border:0;padding:6px 10px;border-radius:6px;cursor:pointer}")
	b.WriteString(".danger{background:#8b2500}</style></head><body>")
	b.WriteString("<h1>0trust.social moderation</h1>")

	b.WriteString("<h2>Banned users</h2><table><tr><th>User</th><th>By</th><th>Reason</th><th></th></tr>")
	for _, ban := range bans {
		fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td>%s</td><td><form method=post action=/moderate/unban><input type=hidden name=user value=%q><button class=btn>Unban</button></form></td></tr>",
			html.EscapeString(ban.User), html.EscapeString(ban.By), html.EscapeString(ban.Reason), ban.User)
	}
	b.WriteString("</table>")
	b.WriteString(`<h3>Ban user</h3><form method=post action=/moderate/ban style="display:flex;gap:8px">`)
	b.WriteString(`<input name=user placeholder=username required><input name=reason placeholder=reason style="flex:1">`)
	b.WriteString(`<button class="btn danger">Ban</button></form>`)

	b.WriteString("<h2>Recent uploads</h2><table><tr><th>ID</th><th>Originator</th><th>Kind</th><th>Status</th><th></th></tr>")
	for _, rec := range recs {
		status := rec.Status
		if status == "" {
			status = moderation.StatusApproved
		}
		fmt.Fprintf(&b, "<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td><td>",
			html.EscapeString(rec.ID), html.EscapeString(rec.Originator), html.EscapeString(string(rec.Kind)), html.EscapeString(status))
		if status != moderation.StatusHidden {
			fmt.Fprintf(&b, `<form method=post action=/moderate/content/hide><input type=hidden name=id value=%q><button class="btn danger">Hide</button></form>`, rec.ID)
		} else {
			fmt.Fprintf(&b, `<form method=post action=/moderate/content/restore><input type=hidden name=id value=%q><button class=btn>Restore</button></form>`, rec.ID)
		}
		b.WriteString("</td></tr>")
	}
	b.WriteString("</table>")

	b.WriteString("<h2>Audit log</h2><ul>")
	for _, entry := range audit {
		fmt.Fprintf(&b, "<li><strong>%s</strong> %s %s <span style=color:#888>%s</span></li>",
			html.EscapeString(entry.Actor), html.EscapeString(entry.Action), html.EscapeString(entry.Target), html.EscapeString(entry.Detail))
	}
	b.WriteString("</ul></body></html>")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(b.String()))
}

func (app *App) handleModBan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	actor, ok := app.requireModerator(w, r)
	if !ok {
		return
	}
	_ = r.ParseForm()
	target := strings.ToLower(strings.TrimSpace(r.FormValue("user")))
	reason := strings.TrimSpace(r.FormValue("reason"))
	if err := app.Bans.BanUser(target, actor, reason); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = app.Audit.Record(actor, "ban", target, reason)
	http.Redirect(w, r, "/moderate", http.StatusSeeOther)
}

func (app *App) handleModUnban(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	actor, ok := app.requireModerator(w, r)
	if !ok {
		return
	}
	_ = r.ParseForm()
	target := strings.ToLower(strings.TrimSpace(r.FormValue("user")))
	if err := app.Bans.UnbanUser(target); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = app.Audit.Record(actor, "unban", target, "")
	http.Redirect(w, r, "/moderate", http.StatusSeeOther)
}

func (app *App) handleModHideContent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	actor, ok := app.requireModerator(w, r)
	if !ok {
		return
	}
	_ = r.ParseForm()
	id := strings.TrimSpace(r.FormValue("id"))
	if err := app.Store.SetStatus(id, moderation.StatusHidden); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if rec, ok, _ := app.Store.Get(id); ok {
		app.syncContentSearch(rec)
	}
	_ = app.Audit.Record(actor, "hide_content", id, "")
	http.Redirect(w, r, "/moderate", http.StatusSeeOther)
}

func (app *App) handleModRestoreContent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	actor, ok := app.requireModerator(w, r)
	if !ok {
		return
	}
	_ = r.ParseForm()
	id := strings.TrimSpace(r.FormValue("id"))
	if err := app.Store.SetStatus(id, moderation.StatusApproved); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if rec, ok, _ := app.Store.Get(id); ok {
		app.syncContentSearch(rec)
	}
	_ = app.Audit.Record(actor, "restore_content", id, "")
	http.Redirect(w, r, "/moderate", http.StatusSeeOther)
}