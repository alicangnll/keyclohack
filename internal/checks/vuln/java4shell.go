package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
)

type java4shell struct{ module.Base }

func newJava4Shell() *java4shell { return &java4shell{Base: module.NewBase(java4shellInfo())} }

func java4shellInfo() module.Info {
	return module.Info{
		ID:       "core-cve-2026-114938",
		Name:     "Java4Shell: affected OpenJDK runtime in Keycloak",
		Severity: model.Critical,
		Category: "cve",
		CVEs:     []string{"CVE-2026-114938"},
		CVSS:     9.2,
		Tags:     []string{"keycloak", "cve", "cve2026", "java", "openjdk", "rce", "dependency"},
		Description: "CVE-2026-114938 (Java4Shell) is an out-of-bounds write in the accelerated Base64 decoder of affected " +
			"OpenJDK 17/21/25/27 builds. Keycloak decodes attacker-controlled Base64 before authentication; on " +
			"x86-64 hosts exposing AVX-512 VBMI with Base64 intrinsics enabled this can lead to pre-authentication RCE.",
		Impact: "An unauthenticated attacker may execute arbitrary code in the Keycloak JVM and take over the identity provider.",
		Remediation: "Upgrade the Java runtime to OpenJDK 17.0.21.1+, 21.0.13.1+, 25.0.5.1+ or 27.0.1.1+, or use an updated " +
			"Keycloak container image (for example 26.8.2-3+). If an immediate upgrade is impossible and the host exposes " +
			"AVX-512 VBMI, run the JVM with -XX:UseAVX=2 and verify the CPU feature exposure. Upgrading is the only complete fix.",
		References: []string{
			"https://www.keycloak.org/2026/11/java4shell-vulnerability-cve-2026-114938",
			"https://www.oracle.com/java/technologies/javase/17-0-21-1-relnotes.html",
			"https://access.redhat.com/security/vulnerabilities/RHSB-2026-018",
		},
		Source: "native",
	}
}

func (m *java4shell) Run(ctx context.Context, tc *module.Context) ([]*model.Finding, error) {
	if tc == nil || tc.Target == nil || tc.HTTP == nil || strings.TrimSpace(tc.Target.AdminToken) == "" {
		return nil, nil
	}
	resp, err := tc.HTTP.Get(ctx, tc.Target.ServerInfoURL(),
		httpclient.WithNoCache(),
		httpclient.WithFollowRedirects(false),
		httpclient.WithHeader("Authorization", "Bearer "+strings.TrimSpace(tc.Target.AdminToken)),
		httpclient.WithHeader("Accept", "application/json"))
	if err != nil || resp == nil || resp.Status != 200 {
		return nil, nil
	}
	var payload map[string]any
	if json.Unmarshal(resp.Body, &payload) != nil {
		return nil, nil
	}
	systemInfo, _ := payload["systemInfo"].(map[string]any)
	if systemInfo == nil {
		return nil, nil
	}
	javaVersion := strings.TrimSpace(fmt.Sprint(systemInfo["javaVersion"]))
	if javaVersion == "" || javaVersion == "<nil>" {
		return nil, nil
	}
	version, ok := parseJavaVersion(javaVersion)
	if !ok || !java4shellAffected(version) {
		return nil, nil
	}
	realm := tc.Realm()
	f := tc.NewFinding(m.Info())
	f.ID = "core-cve-2026-114938-" + strings.ReplaceAll(javaVersion, ".", "-")
	f.Name = "Java4Shell: affected OpenJDK runtime " + javaVersion
	f.Realm = realm
	f.Endpoint = tc.Target.ServerInfoURL()
	f.Confidence = model.Tentative
	f.Evidence = fmt.Sprintf("Keycloak serverinfo reports javaVersion=%q; this OpenJDK build is in the affected Java4Shell range. "+
		"Exploitability additionally requires an x86-64 host exposing AVX-512 VBMI to the JVM with Base64 intrinsics enabled "+
		"(and without -XX:UseAVX=2); the scanner cannot verify those CPU/JVM flags remotely. Upgrade the runtime to a fixed build.",
		javaVersion)
	f.Request, f.Response = resp.Evidence()
	f.Extracted = map[string]string{"java_version": javaVersion, "cve": "CVE-2026-114938"}
	return []*model.Finding{f}, nil
}

func parseJavaVersion(raw string) ([4]int, bool) {
	var out [4]int
	raw = strings.TrimSpace(strings.ToLower(raw))
	raw = strings.TrimPrefix(raw, "java version ")
	raw = strings.TrimPrefix(raw, "openjdk ")
	parts := strings.Fields(raw)
	if len(parts) == 0 {
		return out, false
	}
	raw = strings.Trim(parts[0], "()")
	nums := strings.Split(raw, ".")
	if len(nums) < 2 {
		return out, false
	}
	for i := 0; i < 4; i++ {
		if i >= len(nums) {
			break
		}
		value := strings.TrimFunc(nums[i], func(r rune) bool { return r < '0' || r > '9' })
		n, err := strconv.Atoi(value)
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

func java4shellAffected(v [4]int) bool {
	switch v[0] {
	case 17:
		return compareJava(v, [4]int{17, 0, 6, 0}) >= 0 && compareJava(v, [4]int{17, 0, 21, 1}) < 0
	case 21:
		return compareJava(v, [4]int{21, 0, 0, 0}) >= 0 && compareJava(v, [4]int{21, 0, 13, 1}) < 0
	case 25:
		return compareJava(v, [4]int{25, 0, 0, 0}) >= 0 && compareJava(v, [4]int{25, 0, 5, 1}) < 0
	case 27:
		return compareJava(v, [4]int{27, 0, 0, 0}) >= 0 && compareJava(v, [4]int{27, 0, 1, 1}) < 0
	}
	return false
}

func compareJava(a, b [4]int) int {
	for i := range a {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}
