package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/TheOnemoxh/go-api-gateway/internal/auth"
)

func runWith(stdin string, args ...string) (string, error) {
	var out bytes.Buffer
	err := run(context.Background(), args, strings.NewReader(stdin), &out)
	return out.String(), err
}

func TestOneShotCommands(t *testing.T) {
	if out, err := runWith("", "-version"); err != nil || out != version+"\n" {
		t.Errorf("-version: %q, %v", out, err)
	}
	if out, err := runWith("demo-key\r\n", "-hash-api-key"); err != nil || strings.TrimSpace(out) != auth.HashKey("demo-key") {
		t.Errorf("-hash-api-key: %q, %v", out, err)
	}
	if _, err := runWith("", "-hash-api-key"); err == nil {
		t.Error("-hash-api-key accepted empty input")
	}
	if _, err := runWith("", "-log-level", "loud"); err == nil {
		t.Error("unknown log level accepted")
	}
	if _, err := runWith("", "-config", "/nonexistent.yaml"); err == nil {
		t.Error("missing config accepted")
	}
	if _, err := runWith("", "-nope"); err == nil {
		t.Error("unknown flag accepted")
	}
}

// Every config in the repository must stay valid.
func TestShippedConfigsAreValid(t *testing.T) {
	for _, path := range []string{"../../configs/gateway.yaml", "../../deploy/k8s/config/gateway.yaml"} {
		if out, err := runWith("", "-validate", "-config", path); err != nil || !strings.Contains(out, "valid") {
			t.Errorf("%s: %q, %v", path, out, err)
		}
	}
}

func TestHealthcheck(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
	defer srv.Close()
	if _, err := runWith("", "-healthcheck", srv.URL); err != nil {
		t.Errorf("healthy: %v", err)
	}
	status = http.StatusServiceUnavailable
	if _, err := runWith("", "-healthcheck", srv.URL); err == nil {
		t.Error("503 reported healthy")
	}
	if _, err := runWith("", "-healthcheck", "http://127.0.0.1:1"); err == nil {
		t.Error("closed port reported healthy")
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func TestServeReloadAndStop(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer up.Close()
	pub, adm := freeAddr(t), freeAddr(t)
	path := filepath.Join(t.TempDir(), "gateway.yaml")
	write := func(prefix string) {
		doc := fmt.Sprintf("server: {listen: %q, admin_listen: %q}\nupstreams: [{name: svc, targets: [{url: %q}]}]\nroutes: [{name: r, path_prefix: %s, upstream: svc}]\n",
			pub, adm, up.URL, prefix)
		if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	waitFor := func(url string, want int) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			resp, err := http.Get(url)
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == want {
					return
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s never answered %d", url, want)
			}
		}
	}

	write("/one")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	var out bytes.Buffer // read only after run returns
	go func() { done <- run(ctx, []string{"-config", path}, strings.NewReader(""), &out) }()
	waitFor("http://"+pub+"/one", 200)

	write("/two")
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitFor("http://"+pub+"/two", 200)
	waitFor("http://"+pub+"/one", 404)

	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "stopped cleanly") {
		t.Errorf("log: %s", out.String())
	}
}
