package main

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

type byteRange struct {
	start int64
	end   int64
}

func parseRangeHeader(header string, size int64) (byteRange, bool, error) {
	header = strings.TrimSpace(header)
	if header == "" || !strings.HasPrefix(header, "bytes=") {
		return byteRange{}, false, nil
	}
	spec := strings.TrimSpace(strings.TrimPrefix(header, "bytes="))
	if spec == "" {
		return byteRange{}, false, fmt.Errorf("empty range")
	}
	parts := strings.Split(spec, "-")
	if len(parts) != 2 {
		return byteRange{}, false, fmt.Errorf("invalid range")
	}
	var start, end int64
	var err error
	if parts[0] != "" {
		start, err = strconv.ParseInt(parts[0], 10, 64)
		if err != nil || start < 0 {
			return byteRange{}, false, fmt.Errorf("invalid range start")
		}
	}
	if parts[1] != "" {
		end, err = strconv.ParseInt(parts[1], 10, 64)
		if err != nil || end < 0 {
			return byteRange{}, false, fmt.Errorf("invalid range end")
		}
	} else {
		end = size - 1
	}
	if parts[0] == "" {
		// suffix range: bytes=-500
		suffix, err := strconv.ParseInt(parts[1], 10, 64)
		if err != nil || suffix <= 0 {
			return byteRange{}, false, fmt.Errorf("invalid suffix range")
		}
		if suffix > size {
			suffix = size
		}
		start = size - suffix
		end = size - 1
	}
	if start >= size {
		return byteRange{}, false, fmt.Errorf("range start past object")
	}
	if end >= size {
		end = size - 1
	}
	if start > end {
		return byteRange{}, false, fmt.Errorf("invalid range bounds")
	}
	return byteRange{start: start, end: end}, true, nil
}

func writeRangeResponse(w http.ResponseWriter, rec ContentRecord, data []byte, total int64, rng byteRange) {
	w.Header().Set("Content-Type", rec.MIME)
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", rng.start, rng.end, total))
	w.Header().Set("Content-Length", strconv.FormatInt(int64(len(data)), 10))
	w.WriteHeader(http.StatusPartialContent)
	_, _ = w.Write(data)
}