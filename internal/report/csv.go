package report

import (
	"encoding/csv"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

// RenderCSV writes findings as a spreadsheet-friendly CSV. It is used by the
// offline kcwarden audit command and can also be requested from scans.
func RenderCSV(rep *model.Report, w io.Writer, opts Options) error {
	if rep == nil {
		return fmt.Errorf("report: nil report")
	}
	writer := csv.NewWriter(w)
	defer writer.Flush()
	header := []string{"severity", "module", "id", "name", "realm", "endpoint", "confidence", "cvss", "cves", "impact", "evidence", "description", "references"}
	if err := writer.Write(header); err != nil {
		return err
	}
	for _, finding := range rep.Findings {
		if finding == nil {
			continue
		}
		evidence := finding.Evidence
		if opts.ShowEvidence && finding.Response != nil {
			evidence = strings.TrimSpace(finding.Evidence + " HTTP " + strconv.Itoa(finding.Response.Status))
		}
		row := []string{
			finding.Severity.Label(),
			finding.Module,
			finding.ID,
			finding.Name,
			finding.Realm,
			finding.Endpoint,
			string(finding.Confidence),
			strconv.FormatFloat(finding.CVSS, 'f', 1, 64),
			strings.Join(finding.CVEs, " "),
			finding.Impact,
			evidence,
			finding.Description,
			strings.Join(finding.References, " "),
		}
		if err := writer.Write(row); err != nil {
			return err
		}
	}
	return nil
}
