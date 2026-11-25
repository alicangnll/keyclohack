package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/kcwarden"
)

type downloadFlagValues struct {
	baseURL      string
	realm        string
	authRealm    string
	authMethod   string
	user         string
	password     string
	clientID     string
	clientSecret string
	token        string
	output       string
	includeUsers bool
	timeout      int
	insecure     bool
}

func newDownloadCmd() *cobra.Command {
	flags := &downloadFlagValues{}
	cmd := &cobra.Command{
		Use:   "download",
		Short: "Download a Keycloak realm export for offline auditing",
		Long:  "Download a realm export for offline auditing with keyclohack audit.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDownload(cmd, flags)
		},
	}
	cmd.Flags().StringVarP(&flags.baseURL, "url", "u", "", "Keycloak base URL (required)")
	cmd.Flags().StringVarP(&flags.realm, "realm", "r", "master", "realm to export")
	cmd.Flags().StringVar(&flags.authRealm, "auth-realm", "master", "realm used for authentication")
	cmd.Flags().StringVar(&flags.authMethod, "auth-method", "password", "password or client")
	cmd.Flags().StringVar(&flags.user, "user", "", "admin username (password auth)")
	cmd.Flags().StringVar(&flags.password, "password", "", "admin password (or KCWARDEN_KEYCLOAK_PASSWORD)")
	cmd.Flags().StringVar(&flags.clientID, "client-id", "admin-cli", "client id for authentication")
	cmd.Flags().StringVar(&flags.clientSecret, "client-secret", "", "client secret (or KCWARDEN_CLIENT_SECRET)")
	cmd.Flags().StringVar(&flags.token, "token", "", "existing admin access token")
	cmd.Flags().StringVarP(&flags.output, "output", "o", "keycloak-export.json", "output file, use - for stdout")
	cmd.Flags().BoolVar(&flags.includeUsers, "include-users", false, "also fetch users (needed for service-account monitors)")
	cmd.Flags().IntVar(&flags.timeout, "timeout", 30, "request timeout in seconds")
	cmd.Flags().BoolVar(&flags.insecure, "insecure", false, "skip TLS certificate verification")
	_ = cmd.MarkFlagRequired("url")
	return cmd
}

func runDownload(cmd *cobra.Command, flags *downloadFlagValues) error {
	baseURL := strings.TrimRight(strings.TrimSpace(flags.baseURL), "/")
	if _, err := url.ParseRequestURI(baseURL); err != nil {
		return fmt.Errorf("invalid Keycloak URL %q: %w", baseURL, err)
	}
	hc, err := httpclient.New(httpclient.Options{
		Timeout:  time.Duration(flags.timeout) * time.Second,
		Retries:  1,
		Insecure: flags.insecure,
		Log:      rootLog,
	})
	if err != nil {
		return err
	}
	defer hc.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(flags.timeout+10)*time.Second)
	defer cancel()
	token := strings.TrimSpace(flags.token)
	if token == "" {
		token, err = downloadToken(ctx, hc, baseURL, flags)
		if err != nil {
			return err
		}
	}
	export, err := kcwarden.Fetch(ctx, hc, baseURL, token, flags.realm)
	if err != nil {
		return fmt.Errorf("export realm: %w", err)
	}
	if flags.includeUsers {
		kcwarden.FetchUsers(ctx, hc, baseURL, token, flags.realm, export)
	}
	data, err := export.Bytes(flags.includeUsers)
	if err != nil {
		return err
	}
	if flags.output == "-" {
		_, err = os.Stdout.Write(append(data, byte(10)))
		return err
	}
	if err := os.WriteFile(flags.output, append(data, byte(10)), 0o600); err != nil {
		return fmt.Errorf("write export: %w", err)
	}
	return nil
}

func downloadToken(ctx context.Context, hc *httpclient.Client, baseURL string, flags *downloadFlagValues) (string, error) {
	tokenURL := baseURL + "/realms/" + url.PathEscape(flags.authRealm) + "/protocol/openid-connect/token"
	form := url.Values{}
	switch strings.ToLower(strings.TrimSpace(flags.authMethod)) {
	case "password":
		password := flags.password
		if password == "" {
			password = os.Getenv("KCWARDEN_KEYCLOAK_PASSWORD")
		}
		if strings.TrimSpace(flags.user) == "" || password == "" {
			return "", fmt.Errorf("password auth requires --user and --password (or KCWARDEN_KEYCLOAK_PASSWORD)")
		}
		form.Set("grant_type", "password")
		form.Set("username", flags.user)
		form.Set("password", password)
		form.Set("client_id", flags.clientID)
		if flags.clientSecret != "" {
			form.Set("client_secret", flags.clientSecret)
		}
	case "client":
		secret := flags.clientSecret
		if secret == "" {
			secret = os.Getenv("KCWARDEN_CLIENT_SECRET")
		}
		if secret == "" {
			return "", fmt.Errorf("client auth requires --client-secret (or KCWARDEN_CLIENT_SECRET)")
		}
		form.Set("grant_type", "client_credentials")
		form.Set("client_id", flags.clientID)
		form.Set("client_secret", secret)
	default:
		return "", fmt.Errorf("unknown --auth-method %q (password or client)", flags.authMethod)
	}
	resp, err := hc.PostForm(ctx, tokenURL, form,
		httpclient.WithHeader("Accept", "application/json"),
		httpclient.WithNoCache())
	if err != nil {
		return "", fmt.Errorf("token request: %w", err)
	}
	if resp == nil || resp.Status != 200 {
		status := 0
		if resp != nil {
			status = resp.Status
		}
		return "", fmt.Errorf("token endpoint returned HTTP %d", status)
	}
	var payload map[string]any
	if err := json.Unmarshal(resp.Body, &payload); err != nil {
		return "", fmt.Errorf("parse token response: %w", err)
	}
	token, _ := payload["access_token"].(string)
	if token == "" {
		return "", fmt.Errorf("token endpoint returned no access_token")
	}
	return token, nil
}
