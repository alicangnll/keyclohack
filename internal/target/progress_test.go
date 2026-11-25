package target

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/progress"
	"github.com/hakanyavuz/keyclohack/internal/testutil"
)

func TestDiscoverEmitsProgress(t *testing.T) {
	mock := testutil.NewKeycloakMock()
	defer mock.Close()
	client := newTestClient(t)
	tgt, err := New(mock.URL, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	tracker := progress.New(&buf, "always")
	tgt.SetProgress(tracker)
	opts := config.Default()
	opts.Retries = 0
	if err := Discover(context.Background(), tgt, &opts); err != nil {
		t.Fatalf("Discover: %v", err)
	}
	tracker.Close()
	out := buf.String()
	for _, want := range []string{
		"Keycloak discovery",
		"Keycloak found",
		"Realm enumeration",
		"Realms discovered",
		"Client enumeration",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("progress output missing %q:\n%s", want, out)
		}
	}
}
