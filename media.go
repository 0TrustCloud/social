package main

import (
	"net/http"
	"strings"
)

type MediaKind string

const (
	KindImage MediaKind = "image"
	KindAudio MediaKind = "audio"
	KindVideo MediaKind = "video"
)

type MediaLimits struct {
	MaxImageMB int64
	MaxAudioMB int64
	MaxVideoMB int64
}

func (l MediaLimits) MaxBytes(kind MediaKind) int64 {
	switch kind {
	case KindImage:
		return l.MaxImageMB * 1024 * 1024
	case KindAudio:
		return l.MaxAudioMB * 1024 * 1024
	case KindVideo:
		return l.MaxVideoMB * 1024 * 1024
	default:
		return 0
	}
}

func classifyMIME(mime string) (MediaKind, bool) {
	mime = strings.ToLower(strings.TrimSpace(strings.Split(mime, ";")[0]))
	switch {
	case strings.HasPrefix(mime, "image/"):
		return KindImage, true
	case strings.HasPrefix(mime, "audio/"):
		return KindAudio, true
	case mime == "video/mp4", mime == "video/webm":
		return KindVideo, true
	default:
		return "", false
	}
}

func detectMIME(data []byte, header string) string {
	header = strings.TrimSpace(strings.Split(header, ";")[0])
	if header != "" && header != "application/octet-stream" {
		return header
	}
	return http.DetectContentType(data)
}