package adid

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	manifestNoTracking = "<dict><key>NSPrivacyTracking</key>\n\t<false/></dict>"
	manifestTracking   = "<dict><key>NSPrivacyTracking</key><true/></dict>"
)

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestAssess(t *testing.T) {
	podfile := "platform :ios, '15.0'\n$FirebaseAnalyticsWithoutAdIdSupport = true\n"
	cases := []struct {
		name      string
		files     map[string]string
		manifests []string
		inSource  bool
		want      bool
	}{
		{"podfile flag, tracking false", map[string]string{"ios/Podfile": podfile, "ios/Podfile.lock": "  - FirebaseAnalytics/Core (12.0.0)\n"}, []string{manifestNoTracking}, false, true},
		{"lock WithoutAdIdSupport subspec", map[string]string{"ios/Podfile.lock": "  - FirebaseAnalytics/WithoutAdIdSupport (10.0.0):\n    - GoogleAppMeasurement/WithoutAdIdSupport (= 10.0.0)\n"}, []string{manifestNoTracking}, false, true},
		{"commented flag does not count", map[string]string{"ios/Podfile": "# $FirebaseAnalyticsWithoutAdIdSupport = true\n"}, []string{manifestNoTracking}, false, false},
		{"default Firebase pulls IdentitySupport", map[string]string{"ios/Podfile": podfile, "ios/Podfile.lock": "  - GoogleAppMeasurement/IdentitySupport (12.0.0)\n"}, []string{manifestNoTracking}, false, false},
		{"AdSupport linked in the Xcode project", map[string]string{"ios/Podfile": podfile, "ios/Runner.xcodeproj/project.pbxproj": "/* AdSupport.framework in Frameworks */"}, []string{manifestNoTracking}, false, false},
		{"manifest declares tracking", map[string]string{"ios/Podfile": podfile}, []string{manifestTracking}, false, false},
		{"manifest silent on tracking", map[string]string{"ios/Podfile": podfile}, []string{"<dict/>"}, false, false},
		{"source reads the IDFA", map[string]string{"ios/Podfile": podfile}, []string{manifestNoTracking}, true, false},
		{"no Firebase ad-ID opt-out", map[string]string{"ios/Podfile": "platform :ios, '15.0'\n"}, []string{manifestNoTracking}, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for rel, content := range tc.files {
				write(t, root, rel, content)
			}
			reason, ok := Assess(root, tc.manifests, tc.inSource)
			if ok != tc.want {
				t.Fatalf("Assess = %v (%q), want %v", ok, reason, tc.want)
			}
			if ok && !strings.Contains(reason, "NSPrivacyTracking false") {
				t.Errorf("reason should explain the decision: %q", reason)
			}
		})
	}
}

func TestUsagePattern(t *testing.T) {
	for _, s := range []string{"import AdSupport", "#import <AdSupport/ASIdentifierManager.h>", "ASIdentifierManager.shared().advertisingIdentifier", "getAdvertisingIdentifier()"} {
		if !UsagePattern.MatchString(s) {
			t.Errorf("UsagePattern missed %q", s)
		}
	}
	for _, s := range []string{"$FirebaseAnalyticsWithoutAdIdSupport = true", "NSUserTrackingUsageDescription"} {
		if UsagePattern.MatchString(s) {
			t.Errorf("UsagePattern matched %q", s)
		}
	}
}
