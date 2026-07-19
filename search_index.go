package main

import (
	"fmt"
	"log"
	"strings"

	"github.com/0TrustCloud/moderation"
	"github.com/0TrustCloud/searchindex"
)

func (app *App) initSearchIndex() {
	app.Search = searchindex.FromEnv("SOCIAL", "social-cdn")
	if app.Search != nil {
		log.Printf("[social] search indexer → %s", app.Search.BaseURL)
	}
}

func (app *App) contentSearchURL(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return ""
	}
	return strings.TrimRight(app.Config.PublicOrigin, "/") + "/c/" + id
}

func (app *App) syncContentSearch(rec ContentRecord) {
	if app.Search == nil || !app.Search.Enabled() {
		return
	}
	url := app.contentSearchURL(rec.ID)
	if url == "" {
		return
	}
	if rec.Status == moderation.StatusHidden || rec.Status == moderation.StatusRejected {
		app.Search.RemoveAsync(url, func(err error) {
			log.Printf("[social] search remove %s: %v", rec.ID, err)
		})
		return
	}
	title := strings.TrimSpace(rec.Title)
	if title == "" {
		title = string(rec.Kind) + " " + rec.ID
	}
	desc := fmt.Sprintf("%s · %s · by %s", rec.Kind, rec.MIME, rec.Originator)
	body := strings.Join(filterNonEmpty([]string{
		rec.Title,
		string(rec.Kind),
		rec.MIME,
		rec.Originator,
		rec.ID,
	}), " ")
	app.Search.IndexAsync(searchindex.Document{
		URL:         url,
		Title:       title,
		Description: desc,
		Body:        body,
		Source:      "social-cdn",
	}, func(err error) {
		log.Printf("[social] search index %s: %v", rec.ID, err)
	})
}

func filterNonEmpty(parts []string) []string {
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
