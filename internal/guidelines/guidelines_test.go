package guidelines

import (
	"strings"
	"testing"
)

// The October 16, 2026 revision added 2.3.14 and 2.5.19; both must resolve by
// section and be reachable by search.
func TestOct2026Sections(t *testing.T) {
	db, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for section, want := range map[string]string{
		"2.5.19":   "hidden, dormant, or undocumented",
		"2.3.14":   "Creative assets",
		"3.1.1(a)": "permitted destination",
	} {
		g, ok := db.Get(section)
		if !ok {
			t.Errorf("section %s missing", section)
			continue
		}
		if !strings.Contains(g.Content, want) {
			t.Errorf("section %s content lacks %q", section, want)
		}
	}
	var found bool
	for _, g := range db.Search("dormant") {
		if g.Section == "2.5.19" {
			found = true
		}
	}
	if !found {
		t.Error("search for 'dormant' did not return 2.5.19")
	}
}
