package components

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/hakanyavuz/keyclohack/internal/cvedb"
)

const (
	// defaultMaxFileBytes bounds the size of a single scanned file.
	defaultMaxFileBytes int64 = 256 << 20
	// peekBytes is how much of an unknown file is read for content sniffing.
	peekBytes int64 = 64 << 10
	// maxFileWarnings caps the warnings reported per file.
	maxFileWarnings = 25
)

// Options configures a component scan.
type Options struct {
	// Paths are local files or directories to scan recursively.
	Paths []string
	// OperatorManifest optionally points at a Keycloak Operator manifest whose
	// server image tag identifies the deployed Keycloak release.
	OperatorManifest string
	// IncludeTests includes test-scoped dependencies (default false).
	IncludeTests bool
	// MaxFileBytes skips larger files (default 256 MiB).
	MaxFileBytes int64
	// Advisories overrides the embedded advisory database; intended for tests.
	Advisories []*cvedb.Advisory
}

// Scanner performs offline component scans. It never performs network I/O.
type Scanner struct {
	opts       Options
	index      *advisoryIndex
	rangeCache map[string]*cvedb.Range
}

// New validates options and prepares the advisory index.
func New(opts Options) (*Scanner, error) {
	opts.Paths = append([]string(nil), opts.Paths...)
	opts.OperatorManifest = strings.TrimSpace(opts.OperatorManifest)
	if len(opts.Paths) == 0 && opts.OperatorManifest == "" {
		return nil, errors.New("no input paths provided")
	}
	for _, path := range opts.Paths {
		path = strings.TrimSpace(path)
		if path == "" {
			return nil, errors.New("empty input path")
		}
		if _, err := os.Stat(path); err != nil {
			return nil, fmt.Errorf("inspect input %q: %w", path, err)
		}
	}
	if opts.OperatorManifest != "" {
		info, err := os.Stat(opts.OperatorManifest)
		if err != nil {
			return nil, fmt.Errorf("inspect operator manifest %q: %w", opts.OperatorManifest, err)
		}
		if info.IsDir() {
			return nil, fmt.Errorf("operator manifest %q is a directory", opts.OperatorManifest)
		}
	}
	if opts.MaxFileBytes <= 0 {
		opts.MaxFileBytes = defaultMaxFileBytes
	}
	advisories := opts.Advisories
	if advisories == nil {
		loaded, err := cvedb.Load()
		if err != nil {
			return nil, fmt.Errorf("load advisory database: %w", err)
		}
		advisories = loaded
	}
	return &Scanner{
		opts:       opts,
		index:      newAdvisoryIndex(advisories),
		rangeCache: make(map[string]*cvedb.Range),
	}, nil
}

// Scan walks every configured path and correlates the discovered components
// with the advisory database. Parse failures are reported as warnings; only
// an unusable top-level input path aborts the scan.
func (s *Scanner) Scan() (*Report, error) {
	if s == nil {
		return nil, errors.New("nil scanner")
	}
	report := &Report{
		Tool:        "keyclohack",
		Command:     "components",
		GeneratedAt: time.Now().UTC(),
		SurfaceNote: NoteSurface,
	}
	discovered := make([]Component, 0, 64)
	for _, path := range s.opts.Paths {
		if err := s.scanPath(report, &discovered, path); err != nil {
			return nil, err
		}
	}
	if s.opts.OperatorManifest != "" {
		s.scanOperatorFile(report, &discovered, s.opts.OperatorManifest)
	}
	discovered = mergeComponents(discovered)
	findings, warnings := s.matchComponents(discovered)
	report.Warnings = append(report.Warnings, warnings...)
	report.Components = discovered
	report.Findings = findings
	report.finalize()
	if report.Components == nil {
		report.Components = []Component{}
	}
	if report.Findings == nil {
		report.Findings = []Finding{}
	}
	if report.Inputs == nil {
		report.Inputs = []Input{}
	}
	return report, nil
}

// scanPath scans a file or recursively scans a directory.
func (s *Scanner) scanPath(report *Report, discovered *[]Component, path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("inspect input %q: %w", path, err)
	}
	if !info.IsDir() {
		s.scanFile(report, discovered, path, true)
		return nil
	}
	return filepath.WalkDir(path, func(current string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			report.warnf("skip %s: %v", current, walkErr)
			return nil
		}
		if entry.IsDir() {
			if current != path && skipDirectory(entry.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		s.scanFile(report, discovered, current, false)
		return nil
	})
}

// skipDirectory lists directories that are never useful for dependency scans.
func skipDirectory(name string) bool {
	switch strings.ToLower(name) {
	case ".git", ".hg", ".svn", ".gradle", ".m2", "node_modules", ".idea", ".vscode", "__pycache__", ".terraform":
		return true
	}
	return false
}

// parseResult is the outcome of parsing one file.
type parseResult struct {
	Kind            string
	Status          string
	Components      []Component
	KeycloakVersion string
	Warnings        []string
	Detail          string
	Unsupported     bool
}

// scanFile parses one file and merges the discovered components into the scan.
func (s *Scanner) scanFile(report *Report, discovered *[]Component, path string, explicit bool) {
	info, err := os.Stat(path)
	if err != nil {
		report.warnf("skip %s: %v", path, err)
		report.Stats.FilesSkipped++
		return
	}
	if info.Size() > s.opts.MaxFileBytes {
		if explicit {
			report.Inputs = append(report.Inputs, Input{Path: path, Kind: "skipped", Status: InputSkipped, Detail: "file exceeds the configured size limit"})
			report.warnf("skip %s: file is %d bytes, above the %d byte limit", path, info.Size(), s.opts.MaxFileBytes)
		}
		report.Stats.FilesSkipped++
		return
	}
	result := s.parseFile(path, explicit)
	if result.Unsupported {
		if explicit {
			report.Inputs = append(report.Inputs, Input{Path: path, Kind: "unsupported", Status: InputSkipped, Detail: "unsupported input type"})
			report.warnf("skip %s: unsupported input type", path)
		}
		report.Stats.FilesSkipped++
		return
	}
	report.Stats.FilesScanned++
	status := result.Status
	if status == "" {
		status = InputScanned
	}
	report.Inputs = append(report.Inputs, Input{
		Path:       path,
		Kind:       result.Kind,
		Status:     status,
		Components: len(result.Components),
		Detail:     result.Detail,
	})
	report.Warnings = append(report.Warnings, result.Warnings...)
	*discovered = append(*discovered, result.Components...)
	if result.KeycloakVersion != "" && report.KeycloakVersion == "" {
		report.KeycloakVersion = result.KeycloakVersion
	}
}

// scanOperatorFile parses an explicitly configured operator manifest.
func (s *Scanner) scanOperatorFile(report *Report, discovered *[]Component, path string) {
	info, err := os.Stat(path)
	if err != nil {
		report.Inputs = append(report.Inputs, Input{Path: path, Kind: OriginOperatorManifest, Status: InputError, Detail: err.Error()})
		report.warnf("operator manifest %s: %v", path, err)
		return
	}
	if info.Size() > s.opts.MaxFileBytes {
		report.Inputs = append(report.Inputs, Input{Path: path, Kind: OriginOperatorManifest, Status: InputSkipped, Detail: "file exceeds the configured size limit"})
		report.warnf("operator manifest %s: file exceeds the configured size limit", path)
		return
	}
	data, err := readFileLimited(path, s.opts.MaxFileBytes)
	report.Stats.FilesScanned++
	if err != nil {
		report.Inputs = append(report.Inputs, Input{Path: path, Kind: OriginOperatorManifest, Status: InputError, Detail: err.Error()})
		report.warnf("operator manifest %s: %v", path, err)
		return
	}
	components, keycloakVersion, warnings, parseErr := parseOperatorManifest(data, path)
	status := InputScanned
	detail := ""
	if parseErr != nil {
		status = InputError
		detail = parseErr.Error()
		warnings = append(warnings, fmt.Sprintf("%s: %v", path, parseErr))
	}
	report.Inputs = append(report.Inputs, Input{Path: path, Kind: OriginOperatorManifest, Status: status, Components: len(components), Detail: detail})
	report.Warnings = append(report.Warnings, limitWarnings(warnings)...)
	*discovered = append(*discovered, components...)
	if keycloakVersion != "" && report.KeycloakVersion == "" {
		report.KeycloakVersion = keycloakVersion
	}
}

// parseFile dispatches a local file to the matching parser. A panic in a parser
// is converted into an error result so malformed input can never crash a scan.
func (s *Scanner) parseFile(path string, explicit bool) (result parseResult) {
	defer func() {
		if recovered := recover(); recovered != nil {
			result = parseResult{
				Kind:     "error",
				Status:   InputError,
				Detail:   fmt.Sprintf("parser panic: %v", recovered),
				Warnings: []string{fmt.Sprintf("%s: parser panic recovered: %v", path, recovered)},
			}
		}
	}()

	base := filepath.Base(path)
	lower := strings.ToLower(base)
	extension := strings.ToLower(filepath.Ext(base))

	switch {
	case lower == "pom.xml":
		return s.parsePOMFile(path)
	case strings.HasSuffix(lower, ".lockfile"):
		return s.parseGradleFile(path)
	case extension == ".jar" || extension == ".war" || extension == ".ear":
		return s.parseJarPath(path)
	case lower == "manifest.mf":
		data, err := readFileLimited(path, s.opts.MaxFileBytes)
		if err != nil {
			return parseResult{Kind: OriginJarManifest, Status: InputError, Detail: err.Error(), Warnings: []string{fmt.Sprintf("%s: %v", path, err)}}
		}
		components, warnings := manifestComponentsFromData(data, path)
		return parseResult{Kind: OriginJarManifest, Status: InputScanned, Components: components, Warnings: limitWarnings(warnings)}
	}

	if !sniffableExtension(extension) && !explicit {
		return parseResult{Unsupported: true}
	}
	peek, err := peekFile(path, peekBytes)
	if err != nil {
		return parseResult{Status: InputError, Detail: err.Error(), Warnings: []string{fmt.Sprintf("%s: %v", path, err)}}
	}
	switch sniffContent(peek) {
	case sniffCycloneDX:
		data, err := readFileLimited(path, s.opts.MaxFileBytes)
		if err != nil {
			return parseResult{Kind: OriginCycloneDX, Status: InputError, Detail: err.Error(), Warnings: []string{fmt.Sprintf("%s: %v", path, err)}}
		}
		components, warnings, parseErr := parseCycloneDX(data, path)
		if parseErr != nil {
			return parseResult{Kind: OriginCycloneDX, Status: InputError, Detail: parseErr.Error(), Warnings: []string{fmt.Sprintf("%s: %v", path, parseErr)}}
		}
		return parseResult{Kind: OriginCycloneDX, Status: InputScanned, Components: components, Warnings: limitWarnings(warnings)}
	case sniffOperator:
		data, err := readFileLimited(path, s.opts.MaxFileBytes)
		if err != nil {
			return parseResult{Kind: OriginOperatorManifest, Status: InputError, Detail: err.Error(), Warnings: []string{fmt.Sprintf("%s: %v", path, err)}}
		}
		components, keycloakVersion, warnings, parseErr := parseOperatorManifest(data, path)
		if parseErr != nil {
			return parseResult{Kind: OriginOperatorManifest, Status: InputError, Detail: parseErr.Error(), Warnings: []string{fmt.Sprintf("%s: %v", path, parseErr)}}
		}
		return parseResult{Kind: OriginOperatorManifest, Status: InputScanned, Components: components, KeycloakVersion: keycloakVersion, Warnings: limitWarnings(warnings)}
	case sniffMavenTree:
		data, err := readFileLimited(path, s.opts.MaxFileBytes)
		if err != nil {
			return parseResult{Kind: OriginMavenDependencyTree, Status: InputError, Detail: err.Error(), Warnings: []string{fmt.Sprintf("%s: %v", path, err)}}
		}
		components, warnings, parseErr := parseMavenDependencyTree(bytes.NewReader(data), path, s.opts.IncludeTests)
		if parseErr != nil {
			return parseResult{Kind: OriginMavenDependencyTree, Status: InputError, Detail: parseErr.Error(), Warnings: []string{fmt.Sprintf("%s: %v", path, parseErr)}}
		}
		return parseResult{Kind: OriginMavenDependencyTree, Status: InputScanned, Components: components, Warnings: limitWarnings(warnings)}
	case sniffManifest:
		data, err := readFileLimited(path, s.opts.MaxFileBytes)
		if err != nil {
			return parseResult{Kind: OriginJarManifest, Status: InputError, Detail: err.Error(), Warnings: []string{fmt.Sprintf("%s: %v", path, err)}}
		}
		components, warnings := manifestComponentsFromData(data, path)
		return parseResult{Kind: OriginJarManifest, Status: InputScanned, Components: components, Warnings: limitWarnings(warnings)}
	case sniffPOM:
		return s.parsePOMFile(path)
	case sniffJAR:
		return s.parseJarPath(path)
	}
	return parseResult{Unsupported: true}
}

func (s *Scanner) parsePOMFile(path string) parseResult {
	data, err := readFileLimited(path, s.opts.MaxFileBytes)
	if err != nil {
		return parseResult{Kind: OriginMavenPOM, Status: InputError, Detail: err.Error(), Warnings: []string{fmt.Sprintf("%s: %v", path, err)}}
	}
	components, warnings, parseErr := parseMavenPOM(data, path, s.opts.IncludeTests)
	if parseErr != nil {
		return parseResult{Kind: OriginMavenPOM, Status: InputError, Detail: parseErr.Error(), Warnings: []string{fmt.Sprintf("%s: %v", path, parseErr)}}
	}
	return parseResult{Kind: OriginMavenPOM, Status: InputScanned, Components: components, Warnings: limitWarnings(warnings)}
}

func (s *Scanner) parseGradleFile(path string) parseResult {
	data, err := readFileLimited(path, s.opts.MaxFileBytes)
	if err != nil {
		return parseResult{Kind: OriginGradleLockfile, Status: InputError, Detail: err.Error(), Warnings: []string{fmt.Sprintf("%s: %v", path, err)}}
	}
	components, warnings, parseErr := parseGradleLockfile(bytes.NewReader(data), path, s.opts.IncludeTests)
	if parseErr != nil {
		return parseResult{Kind: OriginGradleLockfile, Status: InputError, Detail: parseErr.Error(), Warnings: []string{fmt.Sprintf("%s: %v", path, parseErr)}}
	}
	return parseResult{Kind: OriginGradleLockfile, Status: InputScanned, Components: components, Warnings: limitWarnings(warnings)}
}

func (s *Scanner) parseJarPath(path string) parseResult {
	components, warnings, err := parseJar(path, s.opts.IncludeTests)
	if err != nil {
		return parseResult{Kind: "jar", Status: InputError, Detail: err.Error(), Warnings: []string{fmt.Sprintf("%s: %v", path, err)}}
	}
	return parseResult{Kind: "jar", Status: InputScanned, Components: components, Warnings: limitWarnings(warnings)}
}

// sniffableExtension lists extensions whose content is inspected when scanning
// directories. Explicit file arguments are always sniffed.
func sniffableExtension(extension string) bool {
	switch extension {
	case ".json", ".yaml", ".yml", ".txt", ".log", "":
		return true
	}
	return false
}

type sniffKind int

const (
	sniffNone sniffKind = iota
	sniffCycloneDX
	sniffOperator
	sniffPOM
	sniffManifest
	sniffMavenTree
	sniffJAR
)

var (
	operatorKindRe   = regexp.MustCompile(`(?mi)^\s*"?kind"?\s*:\s*"?Keycloak(?:[:"\s]|$)`)
	manifestHeaderRe = regexp.MustCompile(`(?m)^Manifest-Version:`)
	mavenTreeLineRe  = regexp.MustCompile(`(?m)^\s*(?:\[[A-Z]+\]\s*)?(?:[|+\\-]+\s*)?[A-Za-z0-9_.\-]+:[A-Za-z0-9_.\-]+:`)
)

// sniffContent classifies file content without trusting the file name.
func sniffContent(data []byte) sniffKind {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return sniffNone
	}
	if bytes.HasPrefix(trimmed, []byte("PK\x03\x04")) || bytes.HasPrefix(trimmed, []byte("PK\x05\x06")) {
		return sniffJAR
	}
	if bytes.Contains(data, []byte("CycloneDX")) && (bytes.Contains(data, []byte("bomFormat")) || bytes.Contains(data, []byte("specVersion"))) {
		return sniffCycloneDX
	}
	if bytes.Contains(data, []byte("keycloak.org")) && operatorKindRe.Match(data) {
		return sniffOperator
	}
	if bytes.Contains(data, []byte("<project")) {
		return sniffPOM
	}
	if manifestHeaderRe.Match(data) {
		return sniffManifest
	}
	if mavenTreeLineRe.Match(data) {
		return sniffMavenTree
	}
	return sniffNone
}

// peekFile reads at most limit bytes from the start of a file.
func peekFile(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, limit))
}

// readFileLimited reads a whole file, refusing files above limit bytes.
func readFileLimited(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("file is %d bytes, above the %d byte limit", info.Size(), limit)
	}
	return io.ReadAll(io.LimitReader(file, limit))
}

// limitWarnings caps per-file warnings so malformed trees cannot flood reports.
func limitWarnings(warnings []string) []string {
	if len(warnings) <= maxFileWarnings {
		return warnings
	}
	out := append([]string(nil), warnings[:maxFileWarnings]...)
	out = append(out, fmt.Sprintf("... %d additional warning(s) suppressed", len(warnings)-maxFileWarnings))
	return out
}
