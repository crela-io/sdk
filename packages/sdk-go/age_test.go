package crelalicense

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Gemeinsame Testvektoren mit dem Launcher, dem Node- und dem Rust-SDK.
func TestAgeSignal(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "shared", "age-signal.vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Env      string   `json:"env"`
		Brackets []string `json:"brackets"`
		None     string   `json:"none"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}

	if len(AgeBrackets) != len(v.Brackets) {
		t.Fatalf("%d Altersgruppen, Testvektoren nennen %d", len(AgeBrackets), len(v.Brackets))
	}
	for i, b := range AgeBrackets {
		if string(b) != v.Brackets[i] {
			t.Fatalf("Altersgruppe %d ist %q, erwartet %q", i, b, v.Brackets[i])
		}
		t.Setenv(v.Env, v.Brackets[i])
		if got, ok := AgeSignal(); !ok || got != b {
			t.Fatalf("AgeSignal bei %q: (%q, %v)", v.Brackets[i], got, ok)
		}
	}
	for _, value := range []string{v.None, "21", ""} {
		t.Setenv(v.Env, value)
		if got, ok := AgeSignal(); ok {
			t.Fatalf("AgeSignal bei %q: %q, erwartet kein Signal", value, got)
		}
	}
	os.Unsetenv(v.Env)
	if _, ok := AgeSignal(); ok {
		t.Fatal("ohne Variable darf es kein Signal geben")
	}
}
