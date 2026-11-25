package module

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

// yamlInfo mirrors the info block of a YAML module.
type yamlInfo struct {
	Name        string   `yaml:"name"`
	Severity    string   `yaml:"severity"`
	Category    string   `yaml:"category"`
	Tags        []string `yaml:"tags"`
	CVEs        []string `yaml:"cves"`
	CVSS        float64  `yaml:"cvss"`
	Affected    []string `yaml:"affected"`
	Unsafe      bool     `yaml:"unsafe"`
	Disabled    bool     `yaml:"disabled"`
	Description string   `yaml:"description"`
	Impact      string   `yaml:"impact"`
	Remediation string   `yaml:"remediation"`
	References  []string `yaml:"references"`
	Authors     []string `yaml:"authors"`
}

type yamlModuleFile struct {
	ID   string        `yaml:"id"`
	Info yamlInfo      `yaml:"info"`
	HTTP []yamlRequest `yaml:"http"`
}

type yamlRequest struct {
	Method            string            `yaml:"method"`
	Path              string            `yaml:"path"`
	Headers           map[string]string `yaml:"headers"`
	Body              string            `yaml:"body"`
	FollowRedirects   *bool             `yaml:"follow_redirects"`
	MatchersCondition string            `yaml:"matchers_condition"`
	Matchers          []yamlMatcher     `yaml:"matchers"`
	Extractors        []yamlExtractor   `yaml:"extractors"`
}

type yamlMatcher struct {
	Type      string   `yaml:"type"`
	Status    []int    `yaml:"status"`
	Part      string   `yaml:"part"`
	Words     []string `yaml:"words"`
	Regex     []string `yaml:"regex"`
	Condition string   `yaml:"condition"`
	Negative  bool     `yaml:"negative"`
	Key       string   `yaml:"key"`
	Value     string   `yaml:"value"`
	Path      string   `yaml:"path"`
}

type yamlExtractor struct {
	Type  string   `yaml:"type"`
	Name  string   `yaml:"name"`
	Part  string   `yaml:"part"`
	Regex []string `yaml:"regex"`
	Group int      `yaml:"group"`
	Path  string   `yaml:"path"`
	Key   string   `yaml:"key"`
}

// LoadYAMLFS loads every YAML module under dir from fsys.
func (r *Registry) LoadYAMLFS(fsys fs.FS, dir string) (int, error) {
	if fsys == nil {
		return 0, fmt.Errorf("nil filesystem")
	}
	root := dir
	if root == "" {
		root = "."
	}
	count := 0
	err := fs.WalkDir(fsys, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		switch strings.ToLower(path.Ext(p)) {
		case ".yaml", ".yml":
		default:
			return nil
		}
		data, rerr := fs.ReadFile(fsys, p)
		if rerr != nil {
			return fmt.Errorf("read %s: %w", p, rerr)
		}
		m, perr := parseYAMLModule(data, p)
		if perr != nil {
			return perr
		}
		if rerr := r.Register(m); rerr != nil {
			return fmt.Errorf("%s: %w", p, rerr)
		}
		count++
		return nil
	})
	if err != nil {
		return count, err
	}
	return count, nil
}

// LoadYAMLDir loads YAML modules from a directory on disk.
func (r *Registry) LoadYAMLDir(dir string) (int, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return 0, fmt.Errorf("modules dir %s: %w", dir, err)
	}
	if !info.IsDir() {
		return 0, fmt.Errorf("modules path %s is not a directory", dir)
	}
	return r.LoadYAMLFS(os.DirFS(dir), ".")
}

func parseYAMLModule(data []byte, source string) (Module, error) {
	var doc yamlModuleFile
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%s: invalid YAML: %w", source, err)
	}
	var extra yamlModuleFile
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("%s: multiple YAML documents are not supported; use one module per file", source)
		}
		return nil, fmt.Errorf("%s: invalid trailing YAML: %w", source, err)
	}
	doc.ID = strings.TrimSpace(doc.ID)
	if doc.ID == "" {
		return nil, fmt.Errorf("%s: module has no id", source)
	}
	if strings.TrimSpace(doc.Info.Name) == "" {
		return nil, fmt.Errorf("%s: module %s has no info.name", source, doc.ID)
	}
	severity := model.Info
	if strings.TrimSpace(doc.Info.Severity) != "" {
		sev, err := model.ParseSeverity(doc.Info.Severity)
		if err != nil {
			return nil, fmt.Errorf("%s: module %s: %w", source, doc.ID, err)
		}
		severity = sev
	}
	category := strings.TrimSpace(doc.Info.Category)
	if category == "" {
		if len(doc.Info.CVEs) > 0 {
			category = "cve"
		} else {
			category = "misconfig"
		}
	}
	if len(doc.HTTP) == 0 {
		return nil, fmt.Errorf("%s: module %s has no http requests", source, doc.ID)
	}
	for i := range doc.HTTP {
		req := &doc.HTTP[i]
		if strings.TrimSpace(req.Path) == "" {
			return nil, fmt.Errorf("%s: module %s request %d has no path", source, doc.ID, i+1)
		}
		if req.Method == "" {
			req.Method = "GET"
		}
		req.Method = strings.ToUpper(req.Method)
		if req.MatchersCondition == "" {
			req.MatchersCondition = "and"
		}
		if len(req.Matchers) == 0 && len(req.Extractors) == 0 {
			return nil, fmt.Errorf("%s: module %s request %d has neither matchers nor extractors", source, doc.ID, i+1)
		}
	}

	info := Info{
		ID:          doc.ID,
		Name:        doc.Info.Name,
		Description: strings.TrimSpace(doc.Info.Description),
		Severity:    severity,
		Category:    category,
		CVEs:        cleanStrings(doc.Info.CVEs),
		CVSS:        doc.Info.CVSS,
		Tags:        cleanStrings(doc.Info.Tags),
		References:  cleanStrings(doc.Info.References),
		Remediation: strings.TrimSpace(doc.Info.Remediation),
		Impact:      strings.TrimSpace(doc.Info.Impact),
		Affected:    cleanStrings(doc.Info.Affected),
		Authors:     cleanStrings(doc.Info.Authors),
		Unsafe:      doc.Info.Unsafe,
		Disabled:    doc.Info.Disabled,
		Source:      source,
	}
	return &YAMLModule{info: info, requests: doc.HTTP, source: source}, nil
}

func cleanStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// loadDirForTests exposes directory loading from a plain path.
func loadYAMLFiles(paths []string) ([]Module, error) {
	var out []Module
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		m, err := parseYAMLModule(data, filepath.ToSlash(p))
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}
