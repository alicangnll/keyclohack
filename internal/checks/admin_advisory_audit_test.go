package checks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

func TestAdminAdvisoryAuditReadOnlyFindings(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer advisory-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/admin/realms/master":
			_, _ = w.Write([]byte(`{"realm":"master","id":"master-id","bruteForceProtected":false,"registrationAllowed":true,"verifyEmail":false,"loginWithEmailAllowed":true,"duplicateEmailsAllowed":false,"organizationsEnabled":true,"adminPermissionsEnabled":true,"adminPermissionsClient":{"clientId":"admin-permissions"},"notBefore":1700000000}`))
		case "/admin/realms/master/components":
			_, _ = w.Write([]byte(`[
				{"name":"Allowed Protocol Mapper Types","providerId":"allowed-protocol-mappers","providerType":"org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy","subType":"anonymous","config":{"allowed-protocol-mapper-types":["oidc-usermodel-property-mapper","oidc-address-mapper"]}},
				{"name":"Trusted Hosts","providerId":"trusted-hosts","providerType":"org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy","subType":"anonymous","config":{"trusted-hosts":["*"],"host-sending-registration-request-must-match":["false"],"client-uris-must-match":["false"]}},
				{"name":"Allowed Protocol Mapper Types","providerId":"allowed-protocol-mappers","providerType":"org.keycloak.services.clientregistration.policy.ClientRegistrationPolicy","subType":"authenticated","config":{"allowed-protocol-mapper-types":["oidc-usermodel-attribute-mapper"]}}
			]`))
		case "/admin/realms/master/identity-provider/instances":
			_, _ = w.Write([]byte(`[
				{"alias":"corp-saml","providerId":"saml","enabled":true,"linkOnly":false,"trustEmail":true,"firstBrokerLoginFlowAlias":"first broker login","config":{"validateSignature":"false"}},
				{"alias":"legacy-oidc","providerId":"oidc","enabled":false,"storeToken":true,"linkOnly":true,"config":{"validateSignature":"true"}},
				{"alias":"okta","providerId":"oidc","enabled":true,"linkOnly":true,"config":{"validateSignature":"true"}},
				{"alias":"no-cert-saml","providerId":"saml","enabled":true,"linkOnly":true,"config":{}}
			]`))
		case "/admin/realms/master/clients":
			_, _ = w.Write([]byte(`[
				{"clientId":"ciba-app","attributes":{"oidc.ciba.grant.enabled":"true","require.pushed.authorization.requests":"true"}},
				{"clientId":"uma-app","authorizationServicesEnabled":true,"attributes":{}},
				{"clientId":"plain-app","attributes":{}}
			]`))
		case "/admin/realms/master/authentication/flows":
			_, _ = w.Write([]byte(`[{"id":"flow-browser","alias":"browser","providerId":"basic-flow","topLevel":true,"builtIn":true}]`))
		case "/admin/realms/master/authentication/flows/browser/executions":
			_, _ = w.Write([]byte(`[
				{"id":"exec-1","displayName":"Browser - Conditional OTP","requirement":"CONDITIONAL","providerId":"basic-flow","authenticationFlow":true},
				{"id":"exec-2","displayName":"Username Password Form","requirement":"REQUIRED","providerId":"auth-username-password-form"}
			]`))
		case "/admin/realms/master/organizations":
			_, _ = w.Write([]byte(`[{"id":"org-1","name":"Acme","alias":"acme","enabled":true,"domains":[{"name":"acme.example","verified":true}],"identityProviders":[{"alias":"corp-saml"}]}]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	tc := testChecksContext(t, server.URL)
	tc.Target.AdminToken = "advisory-token"
	findings, err := (&adminAdvisoryAudit{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) == 0 {
		t.Fatal("expected advisory findings")
	}
	names := map[string]bool{}
	var related []string
	for _, finding := range findings {
		if finding == nil {
			t.Fatal("nil finding")
		}
		names[finding.Name] = true
		if finding.Severity > model.Medium {
			t.Fatalf("advisory finding above medium: %s (%s)", finding.Name, finding.Severity)
		}
		if finding.Confidence != model.Certain {
			t.Fatalf("observed configuration finding should be certain: %s (%s)", finding.Name, finding.Confidence)
		}
		if strings.Contains(finding.Evidence, "advisory-token") {
			t.Fatalf("admin token leaked into evidence: %q", finding.Evidence)
		}
		related = append(related, finding.Extracted["related_cves"])
		related = append(related, strings.Join(finding.References, ","))
	}
	for _, want := range []string{
		"Dynamic client registration policy permits claim-forging protocol mapper types",
		"Dynamic client registration does not enforce trusted hosts/domains",
		"Dynamic client registration default-roles policy is not configured",
		"SAML broker corp-saml does not validate incoming signatures",
		"SAML broker no-cert-saml has no pinned signing certificate",
		"Broker account linking is automatic (linkOnly is not enabled)",
		"Disabled identity provider retains broker token storage",
		"CIBA backchannel authentication is enabled on clients",
		"Clients require pushed authorization requests (PAR)",
		"UMA resource servers are configured",
		"Conditional OTP is configured in authentication flow browser",
		"Fine-grained admin permissions (FGAP v2) are enabled",
		"Organizations are enabled",
	} {
		if !names[want] {
			t.Fatalf("missing finding %q in %v", want, names)
		}
	}
	allContext := strings.Join(related, " ")
	for _, cve := range []string{
		"CVE-2026-16102", "CVE-2026-15572", "CVE-2026-16442", "CVE-2026-16443",
		"CVE-2026-97174", "CVE-2026-96445", "CVE-2026-96446", "CVE-2026-114438",
		"CVE-2026-9099", "CVE-2026-133224", "CVE-2026-92358",
	} {
		if !strings.Contains(allContext, cve) {
			t.Fatalf("missing related CVE context %s in %v", cve, allContext)
		}
	}
	for _, finding := range findings {
		if len(finding.CVEs) != 0 {
			t.Fatalf("advisory finding must not claim CVEs: %s -> %v", finding.Name, finding.CVEs)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(methods) == 0 {
		t.Fatal("no admin API requests were recorded")
	}
	for _, method := range methods {
		if method != http.MethodGet {
			t.Fatalf("non-GET request observed: %s", method)
		}
	}
}

func TestAdminAdvisoryAuditQuietWithoutAdminToken(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"realm":"master"}`))
	}))
	defer server.Close()

	tc := testChecksContext(t, server.URL)
	findings, err := (&adminAdvisoryAudit{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected no findings without an admin token, got %+v", findings)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("module issued %d request(s) without an admin token", got)
	}
}

func TestAdminAdvisoryAuditQuietWhenUnauthorized(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodGet {
			t.Errorf("non-GET request: %s %s", r.Method, r.URL.Path)
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()

	tc := testChecksContext(t, server.URL)
	tc.Target.AdminToken = "limited-token"
	findings, err := (&adminAdvisoryAudit{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("401/403 admin API must not produce findings, got %+v", findings)
	}
	if got := requests.Load(); got == 0 {
		t.Fatal("expected at least the realm representation probe")
	}
}

func TestAdminAdvisoryAuditQuietWhenAdvisoryEndpointsBlocked(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin/realms/master":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"realm":"master"}`))
		case "/admin/realms/master/components":
			w.WriteHeader(http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	tc := testChecksContext(t, server.URL)
	tc.Target.AdminToken = "partial-token"
	findings, err := (&adminAdvisoryAudit{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("blocked advisory endpoints must be skipped quietly, got %+v", findings)
	}
}

func TestAdminAdvisoryAuditEmptyDCRPolicies(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin/realms/master":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"realm":"master"}`))
		case "/admin/realms/master/components":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	tc := testChecksContext(t, server.URL)
	tc.Target.AdminToken = "advisory-token"
	findings, err := (&adminAdvisoryAudit{}).Run(context.Background(), tc)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected one inconclusive DCR info finding, got %+v", findings)
	}
	if findings[0].Severity != model.Info || !strings.Contains(findings[0].Name, "No client registration policy components") {
		t.Fatalf("unexpected empty-policy finding: %+v", findings[0])
	}
}

func TestAdminAdvisoryAuditRegistered(t *testing.T) {
	found := false
	for _, candidate := range Modules() {
		info := candidate.Info()
		if info.ID != "core-admin-advisory-audit" {
			continue
		}
		found = true
		if info.Unsafe {
			t.Fatal("advisory module must be read-only (Unsafe=false)")
		}
		if info.Category != "misconfig" {
			t.Fatalf("category = %q, want misconfig", info.Category)
		}
		if info.Source != "native" {
			t.Fatalf("source = %q, want native", info.Source)
		}
		if !info.HasTag("advisory") || !info.HasTag("admin") {
			t.Fatalf("module tags missing advisory/admin: %v", info.Tags)
		}
	}
	if !found {
		t.Fatal("core-admin-advisory-audit is not registered in Modules()")
	}
}
