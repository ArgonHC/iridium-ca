package monitor

import (
	"errors"
	"strings"
	"testing"
)

func TestExplainTLSError(t *testing.T) {
	for _, msg := range []string{"tls: server selected unsupported protocol version 301", "remote error: tls: protocol version not supported"} {
		if got := explainTLSError(errors.New(msg)).Error(); !strings.Contains(got, "TLS 1.0 or 1.1") {
			t.Errorf("%q -> %q", msg, got)
		}
	}
	if got := explainTLSError(errors.New("connection refused")).Error(); got != "connection refused" {
		t.Error(got)
	}
}
