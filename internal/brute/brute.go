// Package brute implements keyclohack's built-in credential checker.
//
// The checker is deliberately conservative: it is opt-in, uses short embedded
// wordlists, spaces every probe with a rate limiter, stops on account lockout
// or persistent HTTP 429 responses, and only ever performs read-only OAuth 2.0
// resource owner password (direct grant) requests against the realm token
// endpoint. It never changes server state.
//
// The canonical wordlists live in package directory wordlists/ and are
// embedded into the binary; identical copies are kept in the repository root
// wordlists/ directory as documentation / user-editable copies.
package brute

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
	"github.com/hakanyavuz/keyclohack/internal/target"
)

// Supported brute force modes.
const (
	// ModeCombo tries every username with every password.
	ModeCombo = "combo"
	// ModeSpray tries each password across all usernames (password spraying).
	ModeSpray = "spray"
	// ModeUserEnum probes usernames with a bogus password and compares the
	// token endpoint error responses. It never claims that a username exists
	// when responses are uniform.
	ModeUserEnum = "user-enum"
)

const (
	// defaultMaxAttempts mirrors config.Default().Brute.MaxAttempts. It is the
	// safety budget applied when the caller passes no limit.
	defaultMaxAttempts = 0 // 0 = no cap; the built-in wordlist is finite

	// maxNotes caps Result.Notes so a hostile endpoint cannot grow memory.
	maxNotes = 100
)

// credentialPair is one username/password candidate.
type credentialPair struct {
	user     string
	password string
}

// priorityCredentialPairs are the common Keycloak default-lab pairs. They are
// attempted before the full Cartesian product so that a small attempt budget
// still covers the most frequently requested username:password combinations.
var priorityCredentialPairs = []credentialPair{
	{"admin", "admin"},
	{"admin", "123456"},
	{"admin", "password"},
	{"user", "password"},
	{"user", "123456"},
	{"demo", "demo"},
	{"demo", "123456"},
	{"test", "123456"},
	{"test", "test"},
}

// discoveredRealmCandidateNames returns every realm discovered in this scan so
// the realm names can also be tested as usernames and passwords (for example
// user:cve, admin:cve, cve:123456). Empty/target-less realms are ignored.
func discoveredRealmCandidateNames(tc *module.Context) []string {
	if tc == nil || tc.Target == nil {
		return nil
	}
	var names []string
	// Only realms actually discovered/registered on the target are used. The
	// primary realm fallback is intentionally not used here: tests and callers
	// that did not run discovery should keep their explicit candidate lists.
	for _, realm := range tc.Target.Realms {
		realm = strings.TrimSpace(realm)
		if realm != "" {
			names = append(names, realm)
		}
	}
	return cleanWordlist(names, true)
}

// buildPriorityPairs combines the common static lab pairs with dynamic pairs
// built from the discovered realm names. Static pairs are only used with the
// built-in wordlists; realm-name pairs are always attempted first when present.
func buildPriorityPairs(includeStatic bool, realms []string) []credentialPair {
	out := make([]credentialPair, 0, len(priorityCredentialPairs)+len(realms)*6)
	seen := map[string]struct{}{}
	add := func(user, password string) {
		if user == "" || password == "" {
			return
		}
		key := user + "\x00" + password
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, credentialPair{user: user, password: password})
	}
	if includeStatic {
		for _, pair := range priorityCredentialPairs {
			add(pair.user, pair.password)
		}
	}
	for _, realm := range realms {
		add("user", realm)
		add("admin", realm)
		add("administrator", realm)
		add(realm, "123456")
		add(realm, "password")
		add(realm, realm)
	}
	return out
}

// defaultAllowedClients are the client ids that are known to be worth trying
// for the direct grant. Target.Clients is intersected with this set when the
// caller did not provide an explicit list.
var defaultAllowedClients = []string{"admin-cli", "account", "security-admin-console"}

// Success is one confirmed credential pair plus the token/role data the
// scanner can use after the brute-force phase.
type Success struct {
	Username          string
	Password          string
	ClientID          string
	Realm             string
	AccessToken       string
	RefreshToken      string
	Roles             []string
	Role              string // admin, user or unknown (token claims; admin API may override)
	IsAdmin           bool   // true when /admin/serverinfo accepted the token
	ServerInfoVersion string
	ServerInfoError   string
	Finding           *model.Finding
}

// Result is the outcome of a brute force run.
type Result struct {
	Success       bool
	Username      string
	Password      string
	ClientID      string
	Realm         string
	AccessToken   string
	RefreshToken  string
	Attempts      int
	Locked        bool
	RateLimited   bool
	PendingAction string // set when credentials are valid but a required action blocks token issuance
	Finding       *model.Finding
	Findings      []*model.Finding
	Successes     []Success
	Notes         []string
}

// action tells the orchestration loops how to react to one probe.
type action int

const (
	actContinue action = iota
	actSkipClient
	actStopRun
)

// Run executes the brute force module against the target.
//
// Run never changes server state: it only posts direct-grant requests to the
// realm token endpoint. On success it returns a critical "Valid credentials
// found" finding and the access/refresh tokens, which the engine may hand to
// authenticated checks. Operational events (invalid clients, disabled direct
// grant, lockout, rate limiting) are reported via Result.Notes; a non-nil
// error means the run could not be completed safely (bad configuration,
// unreachable endpoint, context cancellation, or an abort to avoid hammering a
// failing server).
func Run(ctx context.Context, tc *module.Context, opts config.BruteOptions) (*Result, error) {
	res := &Result{}
	if ctx == nil {
		ctx = context.Background()
	}
	if tc == nil {
		return res, errors.New("brute: nil module context")
	}
	if tc.Target == nil {
		return res, errors.New("brute: nil target")
	}
	if tc.HTTP == nil {
		return res, errors.New("brute: nil http client")
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}

	mode, err := normalizeMode(opts.Mode)
	if err != nil {
		return res, err
	}
	realm := resolveRealm(opts, tc)
	res.Realm = realm

	users, passwords, err := loadWordlists(opts)
	if err != nil {
		return res, err
	}
	// When no explicit --brute-users/--brute-user-wordlist was supplied, use an
	// available admin token to enumerate the realm's real users in addition to
	// the embedded wordlist. Without a token the directory cannot be read; the
	// wordlist remains the candidate set.
	explicitUsers := len(cleanWordlist(opts.Users, true)) > 0 || strings.TrimSpace(opts.UserWordlist) != ""
	if !explicitUsers && strings.TrimSpace(tc.Target.AdminToken) != "" {
		if discovered := discoverRealmUsernames(ctx, tc, realm); len(discovered) > 0 {
			users = mergeUsers(users, discovered)
			res.Notes = append(res.Notes, fmt.Sprintf("realm %s: added %d admin-discovered users to the brute candidate list", realm, len(discovered)))
		}
	}
	realmCandidates := discoveredRealmCandidateNames(tc)
	if len(realmCandidates) > 0 {
		users = mergeUsers(users, realmCandidates)
		passwords = mergeUsers(passwords, realmCandidates)
		res.Notes = append(res.Notes, fmt.Sprintf("realm %s: added discovered realm names to usernames/passwords: %s",
			realm, strings.Join(realmCandidates, ",")))
	}
	clients := resolveClients(opts, tc.Target)

	log := tc.Log
	if log == nil {
		log = slog.Default()
	}

	if mode == ModeBrowser {
		return runBrowser(ctx, tc, opts, res, realm, users, passwords, clients, log)
	}

	tokenURL := strings.TrimSpace(tc.Target.Endpoint(realm, "token"))
	if tokenURL == "" {
		return res, fmt.Errorf("brute: no token endpoint known for realm %q", realm)
	}

	p := &prober{
		ctx:         ctx,
		tc:          tc,
		opts:        opts,
		res:         res,
		log:         log,
		mode:        mode,
		tokenURL:    tokenURL,
		realm:       realm,
		clients:     clients,
		limiter:     newBruteLimiter(opts.RatePerSecond, opts.DelayMS),
		maxAttempts: normalizeMaxAttempts(opts.MaxAttempts),
		notesSeen:   map[string]struct{}{},
		progress:    tc.Target.Progress(),
	}

	if p.progress != nil {
		possible := len(clients) * len(users) * len(passwords)
		if mode == ModeUserEnum {
			possible = len(clients) * len(users)
		}
		total := p.maxAttempts
		if total <= 0 || (possible > 0 && possible < total) {
			total = possible
		}
		p.progress.StartPhase("Credential brute force ("+realm+")", total)
		p.progress.SetDetail("realm=%s mode=%s clients=%d users=%d passwords=%d possible=%d budget=%d",
			realm, mode, len(clients), len(users), len(passwords), possible, p.maxAttempts)
	}

	log.Debug("brute: starting",
		"realm", realm,
		"mode", mode,
		"clients", clients,
		"users", len(users),
		"passwords", len(passwords),
		"max_attempts", p.maxAttempts,
		"rate_per_second", opts.RatePerSecond,
		"delay_ms", opts.DelayMS,
		"stop_on_lockout", opts.StopOnLockout,
		"continue_on_success", opts.ContinueOnSuccess,
	)

	usePriority := len(cleanWordlist(opts.Users, true)) == 0 && strings.TrimSpace(opts.UserWordlist) == "" &&
		len(cleanWordlist(opts.Passwords, true)) == 0 && strings.TrimSpace(opts.PasswordWordlist) == ""
	p.priorityPairs = buildPriorityPairs(usePriority, realmCandidates)
	switch mode {
	case ModeCombo:
		err = p.runCombo(users, passwords, clients, usePriority)
	case ModeSpray:
		err = p.runSpray(users, passwords, clients)
	case ModeUserEnum:
		err = p.runEnum(users, clients)
	}

	p.finalize()

	if p.progress != nil {
		switch {
		case err != nil:
			p.progress.Logf("Brute force aborted after %d attempt(s): %v", res.Attempts, err)
		case res.Success:
			p.progress.Logf("Brute force: valid credentials for %q (client %s, realm %s) after %d attempt(s)",
				res.Username, res.ClientID, res.Realm, res.Attempts)
		default:
			p.progress.Logf("Brute force: %d attempt(s), no valid credentials (locked=%v, rate_limited=%v)",
				res.Attempts, res.Locked, res.RateLimited)
		}
		p.progress.SetDetail("attempted=%d | success=%v | locked=%v | rate_limited=%v",
			res.Attempts, res.Success, res.Locked, res.RateLimited)
		p.progress.EndPhase()
	}

	if err != nil {
		log.Debug("brute: aborted", "attempts", p.attempts, "error", err)
		return res, err
	}
	log.Debug("brute: finished", "attempts", res.Attempts, "success", res.Success,
		"locked", res.Locked, "rate_limited", res.RateLimited)
	return res, nil
}

// runCombo tries client -> username -> password, i.e. every username with
// every password. Iterating client-first keeps the attempt stream focused on
// the most likely client; the default budget is unlimited for the finite
// built-in wordlist.
func (p *prober) runCombo(users, passwords, clients []string, usePriority bool) error {
	tried := map[string]struct{}{}
	try := func(client, user, password string) (bool, error) {
		key := client + "\x00" + user + "\x00" + password
		if _, done := tried[key]; done {
			return false, nil
		}
		tried[key] = struct{}{}
		out, err := p.probe(client, user, password)
		if err != nil {
			return false, err
		}
		if out == nil {
			p.stop = true
			return false, nil
		}
		act, err := p.interpretCredential(out, client, user, password)
		if err != nil {
			return false, err
		}
		if act == actStopRun {
			p.stop = true
		}
		return act == actSkipClient, nil
	}

	// Priority pairs first so the common default-lab credentials are covered
	// even when the attempt budget is small. Pairs not present in explicit user
	// lists are skipped; this never overrides a user-supplied list.
	if len(p.priorityPairs) > 0 {
		for _, pair := range p.priorityPairs {
			if p.stop || !p.hasBudget() {
				break
			}
			if !containsCredential(users, pair.user) || !containsCredential(passwords, pair.password) {
				continue
			}
			for _, client := range clients {
				if p.stop || !p.hasBudget() {
					break
				}
				skipClient, err := try(client, pair.user, pair.password)
				if err != nil {
					return err
				}
				if skipClient {
					break
				}
			}
		}
	}

	for _, client := range clients {
		skipClient := false
		for _, user := range users {
			for _, password := range passwords {
				if p.stop || skipClient || !p.hasBudget() {
					break
				}
				skip, err := try(client, user, password)
				if err != nil {
					return err
				}
				if skip {
					skipClient = true
				}
			}
			if p.stop || skipClient {
				break
			}
		}
		if p.stop {
			break
		}
	}
	return nil
}

func containsCredential(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

// runSpray tries client -> password -> username, i.e. each password is tried
// once against every username before moving on (password spraying).
func (p *prober) runSpray(users, passwords, clients []string) error {
	for _, client := range clients {
		skipClient := false
		for _, password := range passwords {
			skipPassword := false
			for _, user := range users {
				if p.stop || skipClient || skipPassword || !p.hasBudget() {
					break
				}
				out, err := p.probe(client, user, password)
				if err != nil {
					return err
				}
				if out == nil {
					p.stop = true
					break
				}
				act, err := p.interpretCredential(out, client, user, password)
				if err != nil {
					return err
				}
				switch act {
				case actStopRun:
					p.stop = true
				case actSkipClient:
					skipClient = true
					skipPassword = true
				}
			}
			if p.stop || skipClient {
				break
			}
		}
		if p.stop {
			break
		}
	}
	return nil
}

// finalize records counters and a short human summary in Result.Notes.
func (p *prober) finalize() {
	p.res.Attempts = p.attempts

	switch {
	case p.res.Success:
		// Finding and tokens were recorded in recordSuccess.
	case p.mode == ModeUserEnum:
		if p.res.Finding == nil {
			p.note(fmt.Sprintf("user enumeration inconclusive: token endpoint responses were uniform across all probed usernames (%d probe(s))", p.attempts))
		}
	default:
		if p.res.Finding == nil && p.attempts > 0 {
			p.note(fmt.Sprintf("no valid credentials found after %d attempt(s) across %d candidate client(s)", p.attempts, len(p.clients)))
		}
	}

	if p.res.Locked {
		p.note("account lockout/disabled signal detected; further attempts were limited")
	}
	if p.res.RateLimited {
		p.note("token endpoint rate limited the probe; brute force stopped")
	}
	if p.directGrantDisabled {
		p.note("direct grant (resource owner password flow) appears disabled for the candidate clients")
	}
	if p.maxAttempts > 0 && p.attempts >= p.maxAttempts && !p.res.Success && p.mode != ModeUserEnum {
		p.note(fmt.Sprintf("attempt budget exhausted (max_attempts=%d) before a valid credential was found", p.maxAttempts))
	}
	if p.invalidClients > 0 && p.invalidClients == len(p.clients) {
		p.note("all candidate clients were rejected by the token endpoint (invalid_client)")
	}
}

// note appends a de-duplicated note to the result (bounded by maxNotes).
func (p *prober) note(msg string) {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return
	}
	if p.notesSeen == nil {
		p.notesSeen = map[string]struct{}{}
	}
	if _, seen := p.notesSeen[msg]; seen {
		return
	}
	if len(p.res.Notes) >= maxNotes {
		return
	}
	p.notesSeen[msg] = struct{}{}
	p.res.Notes = append(p.res.Notes, msg)
	p.log.Debug("brute: " + msg)
}

// hasBudget reports whether another probe may be sent.
func (p *prober) hasBudget() bool {
	if p.ctx.Err() != nil {
		return false
	}
	return p.maxAttempts <= 0 || p.attempts < p.maxAttempts
}

func normalizeMode(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", ModeCombo:
		return ModeCombo, nil
	case ModeSpray, "password-spray", "password_spray":
		return ModeSpray, nil
	case ModeUserEnum, "user_enum", "userenum", "enum", "username-enumeration":
		return ModeUserEnum, nil
	case ModeBrowser, "form", "form-login", "browser-flow", "login":
		return ModeBrowser, nil
	default:
		return "", fmt.Errorf("brute: unknown mode %q (valid: combo, spray, user-enum, browser)", mode)
	}
}

func normalizeMaxAttempts(n int) int {
	if n <= 0 {
		return 0 // unlimited; the caller can still set a positive cap
	}
	return n
}

// resolveRealm returns opts.Realm when set, then the target realm, then
// "master".
func resolveRealm(opts config.BruteOptions, tc *module.Context) string {
	if realm := strings.TrimSpace(opts.Realm); realm != "" {
		return realm
	}
	if realm := strings.TrimSpace(tc.Realm()); realm != "" {
		return realm
	}
	return "master"
}

// resolveClients picks the client ids to try: explicit opts.ClientIDs, else
// discovered target clients intersected with the known-safe allowed set, else
// the allowed set itself.
func resolveClients(opts config.BruteOptions, tgt *target.Target) []string {
	if explicit := cleanWordlist(opts.ClientIDs, false); len(explicit) > 0 {
		return explicit
	}
	allowed := make(map[string]string, len(defaultAllowedClients))
	for _, c := range defaultAllowedClients {
		allowed[strings.ToLower(c)] = c
	}
	if tgt != nil && len(tgt.Clients) > 0 {
		seen := make(map[string]struct{}, len(tgt.Clients))
		out := make([]string, 0, len(defaultAllowedClients))
		for _, discovered := range tgt.Clients {
			key := strings.ToLower(strings.TrimSpace(discovered))
			if key == "" {
				continue
			}
			canonical, ok := allowed[key]
			if !ok {
				continue
			}
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, canonical)
		}
		if len(out) > 0 {
			return out
		}
	}
	return append([]string(nil), defaultAllowedClients...)
}
