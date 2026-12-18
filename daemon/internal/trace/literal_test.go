package trace

import (
	"strings"
	"testing"
)

func TestLiteralRedactorScrubsRegisteredValuesEverywhere(t *testing.T) {
	r := NewLiteralRedactor(nil)
	r.Add("A1b2-SEEDED-PASSWORD")
	r.Add("abc") // too short to register
	out := r.Redact(TypeExecOutput, map[string]any{
		"data":  "PGPASSWORD=A1b2-SEEDED-PASSWORD\n",
		"argv":  []string{"echo", "A1b2-SEEDED-PASSWORD"},
		"inner": map[string]any{"x": []any{"pre A1b2-SEEDED-PASSWORD post"}},
		"abc":   "abc stays",
		"n":     3,
	})
	flat := strings.Join([]string{out["data"].(string), strings.Join(out["argv"].([]string), " "),
		out["inner"].(map[string]any)["x"].([]any)[0].(string)}, "|")
	if strings.Contains(flat, "SEEDED-PASSWORD") || strings.Count(flat, LiteralMarker) != 3 {
		t.Fatalf("not scrubbed: %s", flat)
	}
	if out["abc"] != "abc stays" || out["n"] != 3 {
		t.Fatalf("unrelated values changed: %v", out)
	}
}
