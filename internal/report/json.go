package report

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/hakanyavuz/keyclohack/internal/model"
)

// RenderJSON writes the scan report as stable, indented JSON.
//
// Findings are ordered deterministically (severity desc, then name and id) and
// the exact model.Report schema is preserved so reports can be re-read with
// model.Report. Timestamps are encoded in RFC 3339 form.
func RenderJSON(rep *model.Report, w io.Writer, opts Options) error {
	if rep == nil {
		return errNilReport
	}

	output := *rep
	output.Findings = sortedFindings(rep.Findings)
	if output.Findings == nil {
		output.Findings = []*model.Finding{}
	}

	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(&output); err != nil {
		return fmt.Errorf("render json report: %w", err)
	}
	return nil
}
