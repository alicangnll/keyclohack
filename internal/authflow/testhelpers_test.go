package authflow

import (
	"encoding/json"
	"testing"
)

// mustJSON marshals value or fails the test.
func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal test JSON: %v", err)
	}
	return encoded
}
