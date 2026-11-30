package core

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestRemoteBackupWebDAV(t *testing.T) {
	c, _ := newTestCore(t)
	if _, err := c.Setup(SetupParams{AdminUsername: "admin", AdminPassword: "Correct-Horse-42!", Passphrase: "first unseal passphrase",
		Topology: TopologySingleTier}); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	files := map[string][]byte{}
	dav := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, _ := r.BasicAuth(); u != "backup" || p != "s3cret-pass" {
			w.WriteHeader(401)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		name := strings.TrimPrefix(r.URL.Path, "/dav/")
		switch r.Method {
		case "MKCOL":
			w.WriteHeader(405)
		case "PUT":
			b, _ := io.ReadAll(r.Body)
			files[name] = b
			w.WriteHeader(201)
		case "DELETE":
			delete(files, name)
			w.WriteHeader(204)
		case "PROPFIND":
			w.WriteHeader(207)
			io.WriteString(w, `<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>/dav/</d:href></d:response>`)
			for n := range files {
				io.WriteString(w, `<d:response><d:href>/dav/`+n+`</d:href></d:response>`)
			}
			io.WriteString(w, `</d:multistatus>`)
		}
	}))
	defer dav.Close()
	a := Actor{Type: "cli", Name: "test"}
	if err := c.SaveRemoteBackup(a, dav.URL+"/dav", "backup", "s3cret-pass", 2); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, n := range []string{"iridium-20260101-000000-daily.tar.gz", "iridium-20260102-000000-daily.tar.gz", "iridium-20260103-000000-daily.tar.gz"} {
		p := filepath.Join(dir, n)
		os.WriteFile(p, []byte("backup "+n), 0o600)
		if err := c.CopyBackupRemote(p); err != nil {
			t.Fatal(err)
		}
	}
	if len(files) != 2 || files["iridium-20260101-000000-daily.tar.gz"] != nil {
		t.Fatalf("remote retention not applied: %v", len(files))
	}
	if st := c.RemoteBackupStatus(); st.LastSuccess.IsZero() || st.LastError != "" {
		t.Fatalf("status %+v", st)
	}
}
