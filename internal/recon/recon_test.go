package recon

import (
	"context"
	"log/slog"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/target"
	"github.com/hakanyavuz/keyclohack/internal/testutil"
)

func TestGatherMock(t *testing.T) {
	mock := testutil.NewKeycloakMock()
	defer mock.Close()
	client, err := httpclient.New(httpclient.Options{Timeout: 5e9, Retries: 0, Log: slog.Default()})
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	tgt, err := target.New(mock.URL, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	opts := config.Default()
	opts.Retries = 0
	if err := target.Discover(context.Background(), tgt, &opts); err != nil {
		t.Fatalf("Discover: %v", err)
	}
	rep, err := Gather(context.Background(), tgt, &opts)
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	if len(rep.Realms) < 2 {
		t.Fatalf("expected master+demo realms, got %+v", rep.Realms)
	}
	var demo, master *Realm
	for i := range rep.Realms {
		switch rep.Realms[i].Name {
		case "demo":
			demo = &rep.Realms[i]
		case "master":
			master = &rep.Realms[i]
		}
	}
	if demo == nil || master == nil {
		t.Fatalf("missing realms: %+v", rep.Realms)
	}
	if demo.Registration != "enabled" {
		t.Fatalf("demo registration = %q, want enabled", demo.Registration)
	}
	if master.Registration != "disabled" {
		t.Fatalf("master registration = %q, want disabled", master.Registration)
	}
	if demo.ForgotPassword != "enabled" {
		t.Fatalf("demo forgot password = %q", demo.ForgotPassword)
	}
	if len(demo.Endpoints) == 0 || demo.Endpoints["issuer"] == "" {
		t.Fatalf("missing endpoints: %+v", demo.Endpoints)
	}
	if len(demo.Clients) == 0 {
		t.Fatal("expected demo clients")
	}
}
