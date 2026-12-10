package codescan

import (
	"os"
	"path/filepath"
	"testing"
)

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func scanTree(t *testing.T, files map[string]string) []Finding {
	t.Helper()
	root := t.TempDir()
	writeTree(t, root, files)
	findings, err := NewScanner(root, false).Scan()
	if err != nil {
		t.Fatal(err)
	}
	return findings
}

func findingByRule(findings []Finding, rule string) *Finding {
	for i := range findings {
		if findings[i].Rule == rule {
			return &findings[i]
		}
	}
	return nil
}

// Flutter's GeneratedPluginRegistrant names every plugin whether or not the
// app uses the feature; it is not evidence of anything.
func TestScanSkipsGeneratedPluginRegistrant(t *testing.T) {
	findings := scanTree(t, map[string]string{
		"ios/Runner/GeneratedPluginRegistrant.m": "#if __has_include(<firebase_analytics/FirebaseAnalyticsPlugin.h>)\n#if __has_include(<in_app_purchase_storekit/InAppPurchasePlugin.h>)\n",
	})
	for _, f := range findings {
		if f.File == "ios/Runner/GeneratedPluginRegistrant.m" {
			t.Errorf("finding on the generated registrant: %+v", f)
		}
	}
}

// Restore Purchases is required only for non-consumables and subscriptions.
func TestIAPRestoreConsumableOnly(t *testing.T) {
	purchase := "import 'package:in_app_purchase/in_app_purchase.dart';\nfinal store = InAppPurchase.instance;\n"

	consumable := scanTree(t, map[string]string{
		"lib/coins.dart": purchase + "await store.buyConsumable(purchaseParam: p);\n",
	})
	f := findingByRule(consumable, "iap-no-restore")
	if f == nil || f.Severity != SeverityInfo {
		t.Fatalf("consumable-only IAP: want an INFO iap-no-restore, got %+v", f)
	}

	for name, extra := range map[string]string{
		"non-consumable": "await store.buyNonConsumable(purchaseParam: p);\n",
		"subscription":   "await store.buyConsumable(purchaseParam: p);\nfinal period = product.subscriptionPeriod;\n",
		"no type signal": "await store.queryProductDetails(ids);\n",
	} {
		got := findingByRule(scanTree(t, map[string]string{"lib/store.dart": purchase + extra}), "iap-no-restore")
		if got == nil || got.Severity != SeverityHigh {
			t.Errorf("%s: want HIGH iap-no-restore, got %+v", name, got)
		}
	}

	restored := scanTree(t, map[string]string{
		"lib/store.dart": purchase + "await store.buyNonConsumable(purchaseParam: p);\nawait store.restorePurchases();\n",
	})
	if f := findingByRule(restored, "iap-no-restore"); f != nil {
		t.Errorf("a restorePurchases() call must satisfy the rule, got %+v", f)
	}
}

// Firebase Analytics built without ad-ID support, NSPrivacyTracking false and
// no IDFA access: ATT has nothing to gate, so the finding is INFO with the
// reason. Adding an ad-tracking SDK restores the HIGH.
func TestMissingATTWithoutAdIDPath(t *testing.T) {
	base := map[string]string{
		"ios/Podfile":                      "$FirebaseAnalyticsWithoutAdIdSupport = true\n",
		"ios/Runner/PrivacyInfo.xcprivacy": "<plist><dict>\n<key>NSPrivacyTracking</key>\n<false/>\n</dict></plist>\n",
		"lib/analytics.dart":               "import 'package:firebase_analytics/firebase_analytics.dart';\n",
	}
	f := findingByRule(scanTree(t, base), "missing-att")
	if f == nil || f.Severity != SeverityInfo {
		t.Fatalf("want an INFO missing-att, got %+v", f)
	}

	withAds := map[string]string{"lib/attribution.dart": "import 'package:appsflyer_sdk/appsflyer_sdk.dart';\n"}
	for k, v := range base {
		withAds[k] = v
	}
	if f := findingByRule(scanTree(t, withAds), "missing-att"); f == nil || f.Severity != SeverityHigh {
		t.Errorf("an ad-tracking SDK must keep missing-att HIGH, got %+v", f)
	}

	delete(base, "ios/Podfile")
	if f := findingByRule(scanTree(t, base), "missing-att"); f == nil || f.Severity != SeverityHigh {
		t.Errorf("default Firebase Analytics (with ad-ID) must keep missing-att HIGH, got %+v", f)
	}
}

// Flutter's ios/Flutter/AppFrameworkInfo.plist describes the Dart
// App.framework; Info.plist checks read the app's own Info.plist only.
func TestInfoPlistRulesSkipAppFrameworkInfo(t *testing.T) {
	findings := scanTree(t, map[string]string{
		"ios/Flutter/AppFrameworkInfo.plist": "<plist><dict><key>CFBundleIdentifier</key><string>io.flutter.flutter.app</string></dict></plist>\n",
		"ios/Runner/Info.plist":              "<plist><dict><key>ITSAppUsesNonExemptEncryption</key><false/></dict></plist>\n",
	})
	if f := findingByRule(findings, "export-compliance"); f != nil {
		t.Errorf("export-compliance read a non-Info.plist: %+v", f)
	}
}
