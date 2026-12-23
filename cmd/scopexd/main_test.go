package main

import (
	"bytes"
	"log"
	"log/slog"
	"strings"
	"testing"
)

func TestHTTPLogKeepsClientTextOut(t *testing.T) {
	var out bytes.Buffer
	logger := log.New(httpLog{slog.New(slog.NewJSONHandler(&out, nil))}, "", 0)

	logger.Printf("http: panic serving 192.0.2.7:4242: private.example.test\nhttp: Accept error: forged")
	if got := out.String(); !strings.Contains(got, "HTTP server reported a fault") ||
		strings.Contains(got, "192.0.2.7") || strings.Contains(got, "private.example.test") || strings.Contains(got, "forged") {
		t.Fatalf("a message with client text gave %s", got)
	}

	out.Reset()
	logger.Printf("http: Accept error: accept tcp 127.0.0.1:8080: too many open files; retrying in 5ms")
	if got := out.String(); !strings.Contains(got, `"level":"ERROR"`) || !strings.Contains(got, "too many open files") {
		t.Fatalf("a failed accept gave %s", got)
	}
}
