package authflow

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

// fakeClock is a deterministic clock whose Sleep advances it.
type fakeClock struct {
	now    time.Time
	sleeps []time.Duration
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Unix(1700000000, 0)} }

func (f *fakeClock) Now() time.Time { return f.now }

func (f *fakeClock) Sleep(_ context.Context, d time.Duration) error {
	f.sleeps = append(f.sleeps, d)
	f.now = f.now.Add(d)
	return nil
}

func TestStartDeviceAuthorization(t *testing.T) {
	var gotForm url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotForm = r.PostForm
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"device_code":"dev-code","user_code":"USER-CODE","verification_uri":"https://idp.example/device","verification_uri_complete":"https://idp.example/device?user_code=USER-CODE","expires_in":600,"interval":2}`))
	}))
	defer server.Close()
	clock := newFakeClock()
	client := New(Options{Transport: NewHTTPTransport(server.Client()), Clock: clock.Now, Sleep: clock.Sleep})
	device, err := client.StartDeviceAuthorization(context.Background(), DeviceAuthorizationRequest{
		DeviceAuthorizationEndpoint: server.URL,
		Client:                      ClientAuth{ClientID: "app", ClientSecret: "shh", Method: ClientAuthSecretBasic},
		Scope:                       []string{"openid", "profile"},
	})
	if err != nil {
		t.Fatalf("StartDeviceAuthorization: %v", err)
	}
	if device.DeviceCode != "dev-code" || device.UserCode != "USER-CODE" {
		t.Fatalf("device = %+v", device)
	}
	if device.ExpiresIn != 600*time.Second || device.Interval != 2*time.Second {
		t.Fatalf("durations expires=%s interval=%s", device.ExpiresIn, device.Interval)
	}
	if device.VerificationURI != "https://idp.example/device" {
		t.Fatalf("verification uri = %q", device.VerificationURI)
	}
	if gotForm.Get("scope") != "openid profile" {
		t.Fatalf("scope = %q", gotForm.Get("scope"))
	}
	// The user code must never be submitted to the server by the client.
	for key := range gotForm {
		if key == "user_code" {
			t.Fatal("device client must not submit user_code")
		}
	}
}

func TestPollDeviceToken(t *testing.T) {
	attempts := 0
	var gotForms []url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotForms = append(gotForms, r.PostForm)
		attempts++
		w.Header().Set("Content-Type", "application/json")
		switch attempts {
		case 1, 2:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"authorization_pending"}`))
		case 3:
			_, _ = w.Write([]byte(`{"access_token":"device-at","token_type":"Bearer","expires_in":60}`))
		default:
			http.Error(w, "unexpected", http.StatusInternalServerError)
		}
	}))
	defer server.Close()
	clock := newFakeClock()
	client := New(Options{Transport: NewHTTPTransport(server.Client()), Clock: clock.Now, Sleep: clock.Sleep})
	authorization := &DeviceAuthorization{DeviceCode: "dev-code", Interval: 2 * time.Second, ExpiresIn: time.Minute, IssuedAt: clock.Now()}
	token, err := client.PollDeviceToken(context.Background(), DeviceTokenRequest{
		TokenEndpoint: server.URL,
		Client:        ClientAuth{ClientID: "app"},
	}, authorization)
	if err != nil {
		t.Fatalf("PollDeviceToken: %v", err)
	}
	if token.AccessToken != "device-at" {
		t.Fatalf("token = %+v", token)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}
	if len(clock.sleeps) != 2 {
		t.Fatalf("sleeps = %v, want 2 interval waits", clock.sleeps)
	}
	for _, sleep := range clock.sleeps {
		if sleep != 2*time.Second {
			t.Fatalf("sleep = %s, want the advertised interval", sleep)
		}
	}
	for _, form := range gotForms {
		if form.Get("grant_type") != GrantTypeDeviceCode || form.Get("device_code") != "dev-code" {
			t.Fatalf("poll form = %v", form)
		}
		if form.Get("client_id") != "app" {
			t.Fatalf("client_id = %q", form.Get("client_id"))
		}
	}
}

func TestPollDeviceTokenSlowDown(t *testing.T) {
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.Header().Set("Content-Type", "application/json")
		if attempts == 1 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"slow_down"}`))
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"at","token_type":"Bearer"}`))
	}))
	defer server.Close()
	clock := newFakeClock()
	client := New(Options{Transport: NewHTTPTransport(server.Client()), Clock: clock.Now, Sleep: clock.Sleep})
	authorization := &DeviceAuthorization{DeviceCode: "dev", Interval: time.Second, ExpiresIn: time.Minute, IssuedAt: clock.Now()}
	if _, err := client.PollDeviceToken(context.Background(), DeviceTokenRequest{TokenEndpoint: server.URL, Client: ClientAuth{ClientID: "app"}}, authorization); err != nil {
		t.Fatalf("PollDeviceToken: %v", err)
	}
	if len(clock.sleeps) != 1 || clock.sleeps[0] != 6*time.Second {
		t.Fatalf("slow_down sleep = %v, want interval + 5s", clock.sleeps)
	}
}

func TestPollDeviceTokenExpired(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"expired_token"}`))
	}))
	defer server.Close()
	clock := newFakeClock()
	client := New(Options{Transport: NewHTTPTransport(server.Client()), Clock: clock.Now, Sleep: clock.Sleep})
	authorization := &DeviceAuthorization{DeviceCode: "dev", Interval: time.Second, ExpiresIn: time.Minute, IssuedAt: clock.Now()}
	_, err := client.PollDeviceToken(context.Background(), DeviceTokenRequest{TokenEndpoint: server.URL, Client: ClientAuth{ClientID: "app"}}, authorization)
	if !errors.Is(err, ErrDeviceAuthorizationExpired) {
		t.Fatalf("error = %v, want ErrDeviceAuthorizationExpired", err)
	}
}

func TestPollDeviceTokenDeadline(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"authorization_pending"}`))
	}))
	defer server.Close()
	clock := newFakeClock()
	client := New(Options{Transport: NewHTTPTransport(server.Client()), Clock: clock.Now, Sleep: clock.Sleep})
	authorization := &DeviceAuthorization{DeviceCode: "dev", Interval: 5 * time.Second, ExpiresIn: 3 * time.Second, IssuedAt: clock.Now()}
	_, err := client.PollDeviceToken(context.Background(), DeviceTokenRequest{TokenEndpoint: server.URL, Client: ClientAuth{ClientID: "app"}}, authorization)
	if !errors.Is(err, ErrDeviceAuthorizationExpired) {
		t.Fatalf("error = %v, want ErrDeviceAuthorizationExpired", err)
	}
	if requests != 1 {
		t.Fatalf("requests = %d, want exactly one poll before the deadline", requests)
	}
}

func TestPollDeviceTokenContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"authorization_pending"}`))
	}))
	defer server.Close()
	clock := newFakeClock()
	clockSleep := func(context.Context, time.Duration) error { return context.Canceled }
	client := New(Options{Transport: NewHTTPTransport(server.Client()), Clock: clock.Now, Sleep: clockSleep})
	authorization := &DeviceAuthorization{DeviceCode: "dev", Interval: time.Second, ExpiresIn: time.Minute, IssuedAt: clock.Now()}
	_, err := client.PollDeviceToken(ctx, DeviceTokenRequest{TokenEndpoint: server.URL, Client: ClientAuth{ClientID: "app"}}, authorization)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
}

func TestPollDeviceTokenUnsupportedError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"access_denied"}`))
	}))
	defer server.Close()
	clock := newFakeClock()
	client := New(Options{Transport: NewHTTPTransport(server.Client()), Clock: clock.Now, Sleep: clock.Sleep})
	authorization := &DeviceAuthorization{DeviceCode: "dev", Interval: time.Second, ExpiresIn: time.Minute, IssuedAt: clock.Now()}
	_, err := client.PollDeviceToken(context.Background(), DeviceTokenRequest{TokenEndpoint: server.URL, Client: ClientAuth{ClientID: "app"}}, authorization)
	var oauthErr *OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Code != "access_denied" {
		t.Fatalf("error = %v, want access_denied", err)
	}
}
