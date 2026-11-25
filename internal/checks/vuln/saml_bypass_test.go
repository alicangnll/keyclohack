package vuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/version"
)

func TestCVE2026117691NoAdminIsInfoNotCritical(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/protocol/saml/descriptor") {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(`<?xml version="1.0"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="x"><md:IDPSSODescriptor/></md:EntityDescriptor>`))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	tc, _ := testContext(t, server.URL)
	tc.Target.SetVersion(version.MustParse("26.8.1"), "test")
	findings, err := newCVE2026117691().Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].Severity != model.Info {
		t.Fatalf("descriptor alone must be info, got %+v", findings)
	}
	if !strings.Contains(findings[0].Evidence, "does not prove") {
		t.Fatalf("evidence should warn descriptor is not proof: %q", findings[0].Evidence)
	}
}

func TestCVE2026117691AdminConfirmedSAMLCritical(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/admin/realms/master/clients"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"clientId":"saml-app","protocol":"saml"}]`))
		case strings.HasSuffix(r.URL.Path, "/admin/realms/master/identity-provider/instances"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	tc, _ := testContext(t, server.URL)
	tc.Target.SetVersion(version.MustParse("26.8.1"), "test")
	tc.Target.AdminToken = "admin-token"
	findings, err := newCVE2026117691().Run(context.Background(), tc)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].Severity != model.Critical {
		t.Fatalf("admin-confirmed SAML must be critical, got %+v", findings)
	}
	if !strings.Contains(findings[0].Evidence, "saml-app") {
		t.Fatalf("evidence = %q", findings[0].Evidence)
	}
}

func TestCVE2026117691Patched(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }))
	defer server.Close()
	tc, _ := testContext(t, server.URL)
	tc.Target.SetVersion(version.MustParse("26.8.2"), "test")
	findings, _ := newCVE2026117691().Run(context.Background(), tc)
	if len(findings) != 0 {
		t.Fatalf("patched version findings = %+v", findings)
	}
}
