package baseline

import (
	"testing"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

func finding(id string, sev model.Severity) *model.Finding {
	return &model.Finding{ID: id, Name: id, Module: "m", Severity: sev, Impact: "x"}
}

func report(findings ...*model.Finding) *model.Report {
	r := &model.Report{Findings: findings}
	r.Finalize()
	return r
}

func TestCompareStatuses(t *testing.T) {
	d, err := Compare(
		report(finding("fixed", model.High), finding("same", model.Low), finding("changed", model.High)),
		report(finding("new", model.Critical), finding("same", model.Low), finding("changed", model.Medium)),
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.New) != 1 || len(d.Fixed) != 1 || len(d.Existing) != 1 || len(d.Changed) != 1 {
		t.Fatalf("unexpected diff: %+v", d.Summary())
	}
	if !d.HasNew() {
		t.Fatal("expected new findings")
	}
}
