package codescan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A symlinked source file may point outside the project, so the walk must not
// read through it: its contents would surface in a finding's code snippet.
func TestScanSkipsSymlinkedFiles(t *testing.T) {
	outside := t.TempDir()
	secret := filepath.Join(outside, "Leak.swift")
	// Split so GitHub push protection doesn't mistake the fixture for a real key.
	if err := os.WriteFile(secret, []byte(`let key = "sk_`+`live_abcdefghijklmnopqrstuvwxyz"`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.Symlink(secret, filepath.Join(root, "Linked.swift")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	findings, err := NewScanner(root, false).Scan()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		if strings.Contains(f.File, "Linked.swift") {
			t.Errorf("symlinked file was scanned: %+v", f)
		}
	}
}

// The secret rule must not re-leak the credential it found: the report keeps
// at most four leading characters of each match.
func TestHardcodedSecretIsMaskedInCode(t *testing.T) {
	r := ruleByID(t, "hardcoded-secrets")
	live := "sk_" + "live_abcdefghijklmnopqrstuvwxyz"
	aws := "AKIAABCDEFGHIJKLMNOP"
	got := r.Check(tsCtx(`const a = "` + live + `", b = "` + aws + `"`))
	if len(got) != 1 {
		t.Fatalf("want 1 finding, got %d", len(got))
	}
	code := got[0].Code
	for _, s := range []string{live, aws, "abcdefghij", "ABCDEFGHIJ"} {
		if strings.Contains(code, s) {
			t.Errorf("finding code leaks %q: %s", s, code)
		}
	}
	if !strings.Contains(code, "sk_l****") || !strings.Contains(code, "AKIA****") {
		t.Errorf("finding code should keep a recognisable prefix: %s", code)
	}
}
