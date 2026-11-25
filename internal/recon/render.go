package recon

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

// RenderOptions controls the console renderer.
type RenderOptions struct {
	Color      bool
	MaxClients int
}

const (
	ansiBold  = "\x1b[1m"
	ansiDim   = "\x1b[2m"
	ansiCyan  = "\x1b[36m"
	ansiGreen = "\x1b[32m"
	ansiRed   = "\x1b[31m"
	ansiReset = "\x1b[0m"
)

func paint(s, code string, color bool) string {
	if !color || code == "" {
		return s
	}
	return code + s + ansiReset
}

// RenderConsole writes a human-readable reconnaissance summary.
func RenderConsole(w io.Writer, rep *Report, opts RenderOptions) error {
	if rep == nil {
		return fmt.Errorf("nil recon report")
	}
	var b strings.Builder
	line := strings.Repeat("=", 78)
	fmt.Fprintf(&b, "%s %s  %s\n", paint("keyclohack recon", ansiBold+ansiCyan, opts.Color), rep.ToolVersion, paint("- non-destructive discovery", ansiDim, opts.Color))
	b.WriteString(line + "\n\n")

	tw := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	row := func(label, value string) {
		fmt.Fprintf(tw, "  %s\t%s\n", label, value)
	}
	row("Target", display(rep.URL))
	row("Base URL", display(rep.BaseURL))
	if rep.AuthPrefix != "" {
		row("Context path", rep.AuthPrefix)
	}
	row("Primary realm", display(rep.PrimaryRealm))
	if rep.Version != "" {
		row("Version", paint(rep.Version, ansiGreen, opts.Color)+" ("+display(rep.VersionSource)+")")
	} else {
		row("Version", paint("not disclosed unauthenticated", ansiDim, opts.Color))
	}
	if len(rep.VersionHints) > 0 {
		row("Version hints", strings.Join(rep.VersionHints, " | "))
	}
	server := rep.Server
	if rep.Edge.Server != "" {
		server = rep.Edge.Server
	}
	if server != "" {
		row("Server / edge", server)
	}
	waf := paint("not detected", ansiDim, opts.Color)
	if rep.Edge.WAF {
		waf = paint("ACTIVE - exploit-like probes blocked (403)", ansiRed, opts.Color)
	}
	row("Edge WAF", waf)
	if rep.Frontend != nil {
		row("Front-end config", fmt.Sprintf("realm=%s clientId=%s url=%s", display(rep.Frontend.Realm), display(rep.Frontend.ClientID), display(rep.Frontend.Endpoint)))
	}
	if rep.LoginTitle != "" {
		row("Login page", fmt.Sprintf("%q (%s)", rep.LoginTitle, display(rep.LoginTheme)))
	}
	if rep.ExternalIDP != "" && rep.ExternalIDP != "unknown" {
		row("External IdP", rep.ExternalIDP)
	}
	if rep.LoginTheme != "" || rep.AccountTheme != "" || rep.AdminTheme != "" {
		row("UI themes", fmt.Sprintf("login=%s account=%s admin=%s", display(rep.LoginTheme), display(rep.AccountTheme), display(rep.AdminTheme)))
	}
	tw.Flush()

	fmt.Fprintf(&b, "\n%s\n", paint(fmt.Sprintf("REALMS (%d)", len(rep.Realms)), ansiBold+ansiCyan, opts.Color))
	b.WriteString(strings.Repeat("-", 78) + "\n")
	tw = tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "  REALM\tREGISTRATION\tFORGOT PW\tACCOUNT CONSOLE\tADMIN CONSOLE\tCLIENTS")
	for _, realm := range rep.Realms {
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\n",
			paint(realm.Name, ansiBold, opts.Color),
			status(realm.Registration, opts.Color),
			status(realm.ForgotPassword, opts.Color),
			status(realm.AccountConsole, opts.Color),
			status(realm.AdminConsole, opts.Color),
			fmt.Sprint(len(realm.Clients)))
	}
	tw.Flush()

	totalClients, directClients := 0, 0
	for _, realm := range rep.Realms {
		for _, c := range realm.Clients {
			totalClients++
			if c.DirectGrant {
				directClients++
			}
		}
	}
	fmt.Fprintf(&b, "\n%s\n", paint(fmt.Sprintf("CLIENTS (%d)", totalClients), ansiBold+ansiCyan, opts.Color))
	b.WriteString(strings.Repeat("-", 78) + "\n")
	if totalClients == 0 {
		b.WriteString("  no OIDC clients discovered\n")
	} else {
		tw = tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "  REALM\tCLIENT ID\tDIRECT GRANT\tTYPE\tNOTE")
		max := opts.MaxClients
		if max <= 0 {
			max = 1000
		}
		shown := 0
		for _, realm := range rep.Realms {
			for _, c := range realm.Clients {
				if shown >= max {
					break
				}
				dg := paint("no", ansiDim, opts.Color)
				if c.DirectGrant {
					dg = paint("YES", ansiRed, opts.Color)
				}
				typeName := c.Type
				if typeName == "" {
					if c.Public {
						typeName = "public"
					} else {
						typeName = "confidential"
					}
				}
				clientType := paint(typeName, ansiDim, opts.Color)
				if typeName == "public" {
					clientType = "public"
				}
				fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n",
					realm.Name, paint(c.ID, ansiBold, opts.Color), dg, clientType, evidence(c.Evidence))
				shown++
			}
		}
		tw.Flush()
	}

	fmt.Fprintf(&b, "\n%s\n", paint("ENDPOINTS", ansiBold+ansiCyan, opts.Color))
	b.WriteString(strings.Repeat("-", 78) + "\n")
	for _, realm := range rep.Realms {
		fmt.Fprintf(&b, "  %s\n", paint(realm.Name, ansiBold, opts.Color))
		tw = tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
		keys := []string{"issuer", "authorization", "token", "logout", "registration", "userinfo", "jwks", "device", "introspection", "revocation", "par", "ciba"}
		for _, key := range keys {
			if value, ok := realm.Endpoints[key]; ok {
				fmt.Fprintf(tw, "    %-14s\t%s\n", key, value)
			}
		}
		tw.Flush()
		if len(realm.Scopes) > 0 {
			fmt.Fprintf(&b, "    scopes         %s\n", strings.Join(realm.Scopes, ", "))
		}
		if len(realm.GrantTypes) > 0 {
			fmt.Fprintf(&b, "    grant types    %s\n", strings.Join(realm.GrantTypes, ", "))
		}
		if len(realm.ResponseTypes) > 0 {
			fmt.Fprintf(&b, "    response types %s\n", strings.Join(realm.ResponseTypes, ", "))
		}
		if len(realm.AuthMethods) > 0 {
			fmt.Fprintf(&b, "    client auth    %s\n", strings.Join(realm.AuthMethods, ", "))
		}
		if len(realm.PKCEMethods) > 0 {
			fmt.Fprintf(&b, "    PKCE methods   %s\n", strings.Join(realm.PKCEMethods, ", "))
		}
		if len(realm.ResponseModes) > 0 {
			fmt.Fprintf(&b, "    response modes %s\n", strings.Join(realm.ResponseModes, ", "))
		}
		if realm.OAuthMetadata != "" {
			fmt.Fprintf(&b, "    OAuth metadata %s\n", realm.OAuthMetadata)
		}
		if realm.WebFinger != "" {
			fmt.Fprintf(&b, "    WebFinger      %s\n", realm.WebFinger)
		}
	}

	fmt.Fprintf(&b, "\n%s\n", strings.Repeat("=", 78))
	fmt.Fprintf(&b, "  Realms: %d   Clients: %d   Direct-grant clients: %d\n",
		len(rep.Realms), totalClients, directClients)
	if rep.Edge.WAF {
		b.WriteString("  " + paint("NOTE:", ansiRed+ansiBold, opts.Color) + " edge WAF blocks exploit-like probes; active CVE checks may be inconclusive from this network.\n")
	}
	b.WriteString("  " + paint("Use 'keyclohack scan' for the full non-destructive vulnerability scan.", ansiDim, opts.Color) + "\n")
	b.WriteString(strings.Repeat("=", 78) + "\n")

	_, err := io.WriteString(w, b.String())
	return err
}

func display(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func btoa(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

func status(s string, color bool) string {
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "enabled"), strings.HasPrefix(lower, "yes"), strings.HasPrefix(lower, "reachable"):
		return paint(s, ansiGreen, color)
	case strings.HasPrefix(lower, "disabled"), strings.HasPrefix(lower, "no"), strings.HasPrefix(lower, "restricted"):
		return paint(s, ansiDim, color)
	case lower == "unknown" || lower == "-":
		return paint(display(s), ansiDim, color)
	}
	return s
}

func evidence(s string) string {
	const max = 70
	s = strings.TrimSpace(s)
	if len(s) > max {
		return s[:max-3] + "..."
	}
	return s
}
