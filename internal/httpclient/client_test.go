package httpclient

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

func newClient(t *testing.T) *Client {
	t.Helper()
	c, err := New(Options{Timeout: 5 * time.Second, Retries: 1, Log: slog.Default()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.CloseIdleConnections)
	return c
}

func TestRetryOnTransientStatus(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	c := newClient(t)
	resp, err := c.Get(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if resp.Status != http.StatusOK || resp.Text() != "ok" {
		t.Fatalf("unexpected response: status=%d body=%q", resp.Status, resp.Text())
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 attempts, got %d", calls.Load())
	}
}

func TestCache(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte("cached"))
	}))
	defer srv.Close()
	client, err := New(Options{Timeout: 5 * time.Second, CacheTTL: time.Minute, Log: slog.Default()})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	for i := 0; i < 3; i++ {
		if _, err := client.Get(context.Background(), srv.URL); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 upstream call, got %d", calls.Load())
	}
	if client.Stats().CacheHits != 2 {
		t.Fatalf("expected 2 cache hits, got %d", client.Stats().CacheHits)
	}
}

func TestRedirectControl(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("final"))
	}))
	defer srv.Close()
	c := newClient(t)
	resp, err := c.Get(context.Background(), srv.URL+"/start", WithFollowRedirects(false))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != http.StatusFound || resp.Location() == "" {
		t.Fatalf("expected raw redirect, got status=%d location=%q", resp.Status, resp.Location())
	}
	resp, err = c.Get(context.Background(), srv.URL+"/start", WithFollowRedirects(true))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != http.StatusOK || resp.Text() != "final" {
		t.Fatalf("expected followed redirect, got status=%d body=%q", resp.Status, resp.Text())
	}
}

func TestPostForm(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("grant_type") != "password" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte("token"))
	}))
	defer srv.Close()
	c := newClient(t)
	resp, err := c.PostForm(context.Background(), srv.URL, url.Values{"grant_type": {"password"}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != http.StatusOK || resp.Text() != "token" {
		t.Fatalf("unexpected response: %d %q", resp.Status, resp.Text())
	}
}

func TestPerRequestMaxBodyBytes(t *testing.T) {
	body := make([]byte, 3000)
	for i := range body {
		body[i] = 'a'
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	client, err := New(Options{Timeout: 5 * time.Second, MaxBodyBytes: 1024, Log: slog.Default()})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	resp, err := client.Get(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Body) != 1024 {
		t.Fatalf("default limit: got %d bytes, want 1024", len(resp.Body))
	}
	resp, err = client.Get(context.Background(), srv.URL, WithMaxBodyBytes(4096))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Body) != 3000 {
		t.Fatalf("override limit: got %d bytes, want 3000", len(resp.Body))
	}
}

func TestInvalidProxy(t *testing.T) {
	if _, err := New(Options{Proxy: "://bad", Log: slog.Default()}); err == nil {
		t.Fatal("expected error for invalid proxy")
	}
}

func TestValidateURLBlocksRequestAndRedirect(t *testing.T) {
	var blockedCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/blocked" {
			blockedCalls.Add(1)
			_, _ = w.Write([]byte("must not happen"))
			return
		}
		http.Redirect(w, r, "/blocked", http.StatusFound)
	}))
	defer srv.Close()
	client, err := New(Options{
		Timeout:         5 * time.Second,
		FollowRedirects: true,
		Log:             slog.Default(),
		ValidateURL: func(raw string) error {
			u, err := url.Parse(raw)
			if err != nil {
				return err
			}
			if u.Path != "/start" {
				return fmt.Errorf("out of scope: %s", u.Path)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	if _, err := client.Get(context.Background(), srv.URL+"/start"); err == nil {
		t.Fatal("redirect to out-of-scope path should fail")
	}
	if blockedCalls.Load() != 0 {
		t.Fatalf("out-of-scope endpoint was requested %d times", blockedCalls.Load())
	}
}
