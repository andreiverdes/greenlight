package privacy

import (
	"os"
	"path/filepath"
	"testing"
)

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Required Reason API detection must match real call sites that pass arguments —
// stat(path, &st) / statfs(&buf) — not only the argument-less stat() form, which
// essentially never appears in real source. The old `stat\(\)` patterns silently
// missed both categories.
func TestRequiredReasonDetectsRealCallSites(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "Disk.swift", "func freeSpace() {\n  var b = statbuf\n  statfs(\"/\", &b)\n}\n")
	writeFile(t, dir, "Files.swift", "func when(path: String) {\n  var s = statbuf\n  stat(path, &s)\n}\n")

	res, err := Scan(dir)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	want := map[string]bool{"Disk Space": false, "File Timestamp": false}
	for _, api := range res.DetectedAPIs {
		if _, ok := want[api]; ok {
			want[api] = true
		}
	}
	for api, found := range want {
		if !found {
			t.Errorf("expected %q detected from a real call site; DetectedAPIs=%v", api, res.DetectedAPIs)
		}
	}
}

// A symlink may point outside the project; the scan must not read through it.
func TestScanSkipsSymlinkedFiles(t *testing.T) {
	outside := t.TempDir()
	writeFile(t, outside, "Disk.swift", "func f() {\n  statfs(\"/\", &b)\n}\n")
	dir := t.TempDir()
	if err := os.Symlink(filepath.Join(outside, "Disk.swift"), filepath.Join(dir, "Disk.swift")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	res, err := Scan(dir)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	for _, api := range res.DetectedAPIs {
		if api == "Disk Space" {
			t.Fatal("Required Reason API detected through a symlinked file")
		}
	}
}

// A Flutter app built with Firebase Analytics' no-IDFA subspec, declaring
// NSPrivacyTracking false and never linking AdSupport, has no tracking path
// for ATT to gate: the finding drops to INFO and says why. The generated
// plugin registrant is not evidence of anything.
func TestTrackingWithoutAdIDDowngradesATT(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"ios/Runner", "lib"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, dir, "ios/Podfile", "$FirebaseAnalyticsWithoutAdIdSupport = true\n")
	writeFile(t, dir, "ios/Runner/PrivacyInfo.xcprivacy", "<plist><dict><key>NSPrivacyTracking</key><false/></dict></plist>")
	writeFile(t, dir, "ios/Runner/GeneratedPluginRegistrant.m", "#import <firebase_analytics/FirebaseAnalyticsPlugin.h>\n#import <google_mobile_ads/FLTGoogleMobileAdsPlugin.h>\n")
	// A comment naming an ads SDK is not one.
	writeFile(t, dir, "lib/analytics.dart", "import 'package:firebase_analytics/firebase_analytics.dart';\n// Attribution links (Google Ads, AdMob) may come later.\n")

	res, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.TrackingSDKs) != 1 || res.TrackingSDKs[0] != "Firebase Analytics" {
		t.Fatalf("TrackingSDKs = %v, want only Firebase Analytics (from Dart code, not the registrant or a comment)", res.TrackingSDKs)
	}
	var att *Finding
	for i := range res.Findings {
		if res.Findings[i].Rule == "privacy-tracking-no-att" {
			att = &res.Findings[i]
		}
	}
	if att == nil || att.Severity != "INFO" {
		t.Fatalf("want the ATT finding downgraded to INFO, got %+v", att)
	}

	// The same app reading the IDFA still needs ATT.
	writeFile(t, dir, "ios/Runner/Ads.swift", "import AdSupport\nlet id = ASIdentifierManager.shared().advertisingIdentifier\n")
	res, err = Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Rule == "privacy-tracking-no-att" && f.Severity != "CRITICAL" {
			t.Errorf("IDFA access must keep the ATT finding CRITICAL, got %s", f.Severity)
		}
	}
}
