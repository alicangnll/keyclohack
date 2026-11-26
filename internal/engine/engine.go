// Package engine orchestrates target discovery, module execution and reporting.
package engine

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hakanyavuz/keyclohack/internal/allowlist"
	"github.com/hakanyavuz/keyclohack/internal/brute"
	"github.com/hakanyavuz/keyclohack/internal/build"
	"github.com/hakanyavuz/keyclohack/internal/checks"
	"github.com/hakanyavuz/keyclohack/internal/config"
	"github.com/hakanyavuz/keyclohack/internal/httpclient"
	"github.com/hakanyavuz/keyclohack/internal/model"
	"github.com/hakanyavuz/keyclohack/internal/module"
	"github.com/hakanyavuz/keyclohack/internal/progress"
	"github.com/hakanyavuz/keyclohack/internal/scope"
	"github.com/hakanyavuz/keyclohack/internal/target"
	embedded "github.com/hakanyavuz/keyclohack/modules"
)

// Engine runs scans against Keycloak targets.
type Engine struct {
	opts      config.Options
	log       *slog.Logger
	reg       *module.Registry
	scope     *scope.Scope
	allowlist []allowlist.Rule
}

// New builds an engine and loads native plus YAML modules.
func New(opts config.Options, log *slog.Logger) (*Engine, error) {
	if log == nil {
		log = slog.Default()
	}
	opts.Normalize()
	reg := module.NewRegistry()
	if err := reg.RegisterAll(checks.Modules()...); err != nil {
		return nil, fmt.Errorf("register native modules: %w", err)
	}
	if !opts.NoEmbeddedModules {
		n, err := reg.LoadYAMLFS(embedded.FS, "keycloak")
		if err != nil {
			return nil, fmt.Errorf("load embedded YAML modules: %w", err)
		}
		log.Debug("loaded embedded YAML modules", "count", n)
	}
	for _, dir := range opts.ModuleDirs {
		n, err := reg.LoadYAMLDir(dir)
		if err != nil {
			return nil, fmt.Errorf("load modules from %s: %w", dir, err)
		}
		log.Info("loaded custom modules", "dir", dir, "count", n)
	}
	log.Debug("module registry ready", "modules", reg.Len())
	var sc *scope.Scope
	if strings.TrimSpace(opts.ScopeFile) != "" {
		loaded, err := scope.LoadFile(opts.ScopeFile, opts.AllowPrivate)
		if err != nil {
			return nil, fmt.Errorf("load engagement scope: %w", err)
		}
		sc = loaded
	}
	rules, err := allowlist.Load(opts.AllowlistFile)
	if err != nil {
		return nil, err
	}
	return &Engine{opts: opts, log: log, reg: reg, scope: sc, allowlist: rules}, nil
}

// Registry exposes the loaded modules (used by the modules command).
func (e *Engine) Registry() *module.Registry { return e.reg }

// Scan scans one target URL.
func (e *Engine) Scan(ctx context.Context, rawURL string) (*model.Report, error) {
	sc := e.scope
	if sc == nil {
		var err error
		sc, err = scope.FromTargets([]string{rawURL})
		if err != nil {
			return nil, err
		}
	}
	if err := sc.Check(rawURL); err != nil {
		return nil, err
	}
	started := time.Now()
	report := &model.Report{
		Tool:      "keyclohack",
		Version:   build.Version,
		StartedAt: started,
		Target:    model.TargetInfo{URL: rawURL},
	}
	client, err := httpclient.New(httpclient.Options{
		Timeout:         e.opts.Timeout(),
		Retries:         e.opts.Retries,
		Insecure:        e.opts.Insecure,
		Proxy:           e.opts.Proxy,
		Headers:         e.opts.Headers,
		UserAgent:       e.opts.UserAgent,
		FollowRedirects: e.opts.FollowRedirects,
		MaxRedirects:    e.opts.MaxRedirects,
		RateLimit:       e.opts.RateLimit,
		CacheTTL:        e.opts.CacheTTL(),
		MaxBodyBytes:    e.opts.MaxBodyBytes,
		Verbose:         e.opts.Verbose,
		Debug:           e.opts.Debug,
		Log:             e.log,
		ValidateURL:     sc.Check,
	})
	if err != nil {
		return nil, fmt.Errorf("create http client: %w", err)
	}
	defer client.CloseIdleConnections()

	t, err := target.New(rawURL, client, e.log.With("target", rawURL))
	if err != nil {
		return nil, err
	}
	tracker := progress.New(os.Stderr, e.opts.Progress)
	defer tracker.Close()
	t.SetProgress(tracker)
	if err := target.Discover(ctx, t, &e.opts); err != nil {
		report.FinishedAt = time.Now()
		report.Errors = append(report.Errors, err.Error())
		report.Finalize()
		return report, err
	}
	report.Target = t.Info()
	tc := &module.Context{
		Target:  t,
		HTTP:    client,
		Options: &e.opts,
		Log:     e.log,
	}

	// Core brute-force phase (opt-in) runs before modules so that a recovered
	// admin token can unlock the exact version and authenticated checks.
	if e.opts.Brute.Enabled {
		e.runBrute(ctx, t, tc, report)
		report.Target = t.Info()
	}

	modules := e.selectModules()
	for _, selected := range modules {
		if strings.HasPrefix(selected.Info().ID, "kcw-") {
			t.SetMetadata("kcwarden_modules_selected", "1")
			break
		}
	}
	e.log.Info("running modules", "count", len(modules), "concurrency", e.opts.Concurrency)
	if tracker.Enabled() {
		tracker.StartPhase("Module scan", len(modules))
		tracker.SetDetail("%d modules, concurrency %d", len(modules), e.opts.Concurrency)
	}
	results := e.runModules(ctx, tc, modules, tracker)
	moduleFindings, moduleErrors := 0, 0
	for _, res := range results {
		report.Modules = append(report.Modules, res.run)
		if res.err != nil {
			moduleErrors++
			report.Errors = append(report.Errors, fmt.Sprintf("%s: %v", res.run.ID, res.err))
			continue
		}
		moduleFindings += len(res.findings)
		report.Findings = append(report.Findings, res.findings...)
	}
	if tracker.Enabled() {
		tracker.SetDetail("findings=%d | errors=%d", moduleFindings, moduleErrors)
		tracker.Logf("Module scan: %d module(s) run, %d finding(s), %d error(s)", len(results), moduleFindings, moduleErrors)
		tracker.EndPhase()
	}
	for _, finding := range report.Findings {
		applyFindingDefaults(finding)
	}
	report.Findings = e.filterFindingsBySeverity(report.Findings)
	report.Findings = dropSupersededVersionFindings(report.Findings)
	report.Findings = mergeRealmFindings(report.Findings)
	if len(e.allowlist) > 0 {
		kept := report.Findings[:0]
		for _, f := range report.Findings {
			if allowlist.Match(e.allowlist, f) {
				continue
			}
			kept = append(kept, f)
		}
		report.Findings = kept
	}
	sort.Slice(report.Modules, func(i, j int) bool { return report.Modules[i].ID < report.Modules[j].ID })
	report.Target = t.Info()
	report.FinishedAt = time.Now()
	report.Finalize()
	if t.VersionString() == "" && (t.Authenticated || e.opts.AdminToken != "" || e.opts.AdminUser != "") {
		hint := t.VersionHint
		if hint == "" {
			hint = "authenticated context could not read /admin/serverinfo"
		}
		if t.Authenticated {
			e.log.Warn("exact Keycloak version still unavailable after authentication", "hint", hint)
		} else {
			e.log.Warn("exact Keycloak version unavailable; admin credentials did not establish an admin API token", "hint", hint)
		}
	}
	e.log.Info("scan finished",
		"target", rawURL,
		"findings", report.Stats.Total,
		"critical", report.Stats.Critical,
		"high", report.Stats.High,
		"duration", report.DurationMS)
	return report, nil
}

// ScanAll scans multiple targets sequentially.
func (e *Engine) ScanAll(ctx context.Context, urls []string) ([]*model.Report, []error) {
	var reports []*model.Report
	var errs []error
	for _, u := range urls {
		rep, err := e.Scan(ctx, u)
		if rep != nil {
			reports = append(reports, rep)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", u, err))
		}
	}
	return reports, errs
}

type moduleResult struct {
	run      model.ModuleRun
	findings []*model.Finding
	err      error
}

func (e *Engine) runModules(ctx context.Context, tc *module.Context, modules []module.Module, tracker *progress.Tracker) []moduleResult {
	if len(modules) == 0 {
		return nil
	}
	workers := e.opts.Concurrency
	if workers > len(modules) {
		workers = len(modules)
	}
	if workers < 1 {
		workers = 1
	}
	jobs := make(chan module.Module)
	results := make(chan moduleResult, len(modules))
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for m := range jobs {
				res := e.runModule(ctx, tc, m)
				if tracker != nil {
					tracker.Advance(1)
					tracker.SetDetail("last=%s | findings=%d | err=%v", res.run.ID, res.run.Findings, res.err)
				}
				results <- res
			}
		}()
	}
	go func() {
		for _, m := range modules {
			jobs <- m
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()
	out := make([]moduleResult, 0, len(modules))
	for res := range results {
		out = append(out, res)
	}
	return out
}

func (e *Engine) runModule(ctx context.Context, tc *module.Context, m module.Module) (res moduleResult) {
	info := m.Info()
	res.run = model.ModuleRun{ID: info.ID, Name: info.Name}
	start := time.Now()
	timeout := time.Duration(e.opts.TimeoutSeconds*3+30) * time.Second
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	defer func() {
		res.run.Duration = time.Since(start)
		if r := recover(); r != nil {
			res.err = fmt.Errorf("panic: %v", r)
			e.log.Error("module panicked", "module", info.ID, "panic", r)
		}
	}()
	findings, err := m.Run(runCtx, tc)
	if err != nil {
		res.err = err
		return res
	}
	for _, f := range findings {
		if f == nil {
			continue
		}
		if f.Category == "" {
			f.Category = info.Category
		}
		if f.Confidence == "" {
			f.Confidence = model.Firm
		}
		applyFindingDefaults(f)
		if verr := f.Validate(); verr != nil {
			e.log.Warn("dropping invalid finding", "module", info.ID, "error", verr)
			continue
		}
		res.findings = append(res.findings, f)
	}
	res.run.Findings = len(res.findings)
	return res
}

func (e *Engine) runBrute(ctx context.Context, t *target.Target, tc *module.Context, report *model.Report) {
	start := time.Now()
	run := model.ModuleRun{ID: "core-brute", Name: "Credential brute force"}
	defer func() {
		run.Duration = time.Since(start)
		report.Modules = append(report.Modules, run)
	}()

	realms := t.RealmsOrPrimary()
	if configured := strings.TrimSpace(e.opts.Brute.Realm); configured != "" {
		realms = []string{configured}
	}
	if len(realms) == 0 {
		realms = []string{t.Realm}
	}
	e.log.Info("starting brute force", "mode", e.opts.Brute.Mode, "realms", realms)

	var findings []*model.Finding
	var notes []string
	var errs []string
	totalAttempts := 0
	var adminToken, fallbackToken string
	for _, realm := range realms {
		if ctx.Err() != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", realm, ctx.Err()))
			break
		}
		opts := e.opts.Brute
		opts.Realm = realm
		res, err := brute.Run(ctx, tc, opts)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", realm, err))
			e.log.Debug("brute force realm failed", "realm", realm, "error", err)
			continue
		}
		if res == nil {
			continue
		}
		totalAttempts += res.Attempts
		for _, note := range res.Notes {
			notes = append(notes, realm+": "+note)
		}
		for i := range res.Successes {
			success := &res.Successes[i]
			if strings.TrimSpace(success.AccessToken) == "" {
				continue
			}
			if fallbackToken == "" {
				fallbackToken = success.AccessToken
			}
			t.AdminToken = success.AccessToken
			t.Authenticated = true
			si, serr := t.ProbeServerInfo(ctx)
			if serr == nil {
				success.IsAdmin = true
				success.Role = "admin"
				success.ServerInfoVersion = t.VersionString()
				if adminToken == "" {
					adminToken = success.AccessToken
					e.log.Info("exact Keycloak version recovered with brute-forced admin credentials",
						"realm", success.Realm, "username", success.Username, "version", t.VersionString())
				}
			} else {
				success.ServerInfoError = serr.Error()
				if success.Role == "" {
					success.Role = "user"
				}
				if t.VersionString() == "" {
					hint := fmt.Sprintf("brute-forced credential realm=%q username=%q role=%q could not read /admin/serverinfo (%v); exact version requires a realm-admin token",
						success.Realm, success.Username, success.Role, serr)
					if t.VersionHint == "" {
						t.VersionHint = hint
					} else if !strings.Contains(t.VersionHint, "brute-forced credential") {
						t.VersionHint += "; " + hint
					}
				}
				e.log.Debug("brute token cannot read serverinfo",
					"realm", success.Realm, "username", success.Username, "role", success.Role, "error", serr)
			}
			annotateBruteSuccess(success)
			if success.Finding != nil {
				findings = append(findings, success.Finding)
				run.Findings++
			}
			_ = si
		}
		for _, finding := range res.Findings {
			if containsFinding(findings, finding) {
				continue
			}
			findings = append(findings, finding)
			run.Findings++
		}
		if res.Finding != nil && len(res.Successes) == 0 && !containsFinding(findings, res.Finding) {
			findings = append(findings, res.Finding)
			run.Findings++
		}
	}
	if adminToken == "" {
		adminToken = fallbackToken
	}
	if adminToken != "" {
		t.AdminToken = adminToken
		t.Authenticated = true
	}
	report.Findings = append(report.Findings, findings...)
	if len(errs) > 0 {
		run.Error = strings.Join(errs, "; ")
		for _, item := range errs {
			report.Errors = append(report.Errors, "brute: "+item)
		}
	}
	if len(notes) > 0 {
		e.log.Debug("brute force notes", "notes", strings.Join(notes, " | "))
		if run.Findings == 0 {
			run.Skipped = strings.Join(notes, "; ")
		}
	}
	e.log.Info("brute force finished", "realms", len(realms), "attempts", totalAttempts, "successes", len(findings))
}

func annotateBruteSuccess(success *brute.Success) {
	if success == nil || success.Finding == nil {
		return
	}
	finding := success.Finding
	finding.Extracted["role"] = success.Role
	finding.Extracted["roles"] = strings.Join(success.Roles, ",")
	finding.Extracted["admin_api"] = fmt.Sprintf("%t", success.IsAdmin)
	if success.ServerInfoVersion != "" {
		finding.Extracted["serverinfo_version"] = success.ServerInfoVersion
	}
	if success.ServerInfoError != "" {
		finding.Extracted["serverinfo_error"] = success.ServerInfoError
	}
	finding.Evidence += fmt.Sprintf("; role=%q roles=%v admin_api=%t", success.Role, success.Roles, success.IsAdmin)
	if success.ServerInfoVersion != "" {
		finding.Evidence += " serverinfo_version=" + success.ServerInfoVersion
	} else if success.ServerInfoError != "" {
		finding.Evidence += " serverinfo_error=" + success.ServerInfoError
	}
}

func containsFinding(findings []*model.Finding, target *model.Finding) bool {
	if target == nil {
		return true
	}
	for _, finding := range findings {
		if finding == target {
			return true
		}
	}
	return false
}

// filterFindingsBySeverity drops findings whose severity is not selected.
func (e *Engine) filterFindingsBySeverity(findings []*model.Finding) []*model.Finding {
	if len(e.opts.Severities) == 0 {
		return findings
	}
	allowed := map[model.Severity]bool{}
	for _, s := range e.opts.Severities {
		if sev, err := model.ParseSeverity(s); err == nil {
			allowed[sev] = true
		}
	}
	if len(allowed) == 0 {
		return findings
	}
	out := findings[:0]
	for _, f := range findings {
		if f != nil && allowed[f.Severity] {
			out = append(out, f)
		}
	}
	return out
}

// dropSupersededVersionFindings removes version-based CVE database findings
// when an active module already reported the same CVE with stronger evidence.
func dropSupersededVersionFindings(findings []*model.Finding) []*model.Finding {
	active := map[string]bool{}
	for _, f := range findings {
		if f == nil || f.Extracted["source"] == "cvedb" {
			continue
		}
		for _, cve := range f.CVEs {
			active[strings.ToUpper(cve)] = true
		}
	}
	if len(active) == 0 {
		return findings
	}
	out := findings[:0]
	for _, f := range findings {
		if f != nil && f.Extracted["source"] == "cvedb" {
			covered := false
			for _, cve := range f.CVEs {
				if active[strings.ToUpper(cve)] {
					covered = true
					break
				}
			}
			if covered {
				continue
			}
		}
		out = append(out, f)
	}
	return out
}

func (e *Engine) selectModules() []module.Module {
	sel := module.Selection{
		Include:     e.opts.Modules,
		Exclude:     e.opts.ExcludeModules,
		Tags:        e.opts.Tags,
		ExcludeTags: e.opts.ExcludeTags,
		Unsafe:      e.opts.Unsafe,
	}
	all := e.reg.Filter(sel)
	if len(e.opts.Severities) == 0 {
		return all
	}
	allowed := map[model.Severity]bool{}
	for _, s := range e.opts.Severities {
		if sev, err := model.ParseSeverity(s); err == nil {
			allowed[sev] = true
		}
	}
	if len(allowed) == 0 {
		return all
	}
	out := all[:0]
	for _, m := range all {
		if allowed[m.Info().Severity] {
			out = append(out, m)
		}
	}
	return out
}
