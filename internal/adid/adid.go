// Package adid decides whether an iOS build has any path to the advertising
// identifier (IDFA). App Tracking Transparency gates IDFA access and tracking;
// an analytics SDK built without its ad-ID component, in an app that declares
// it does not track and never links AdSupport, does not need the ATT prompt.
//
// The privacy scan and the code scan both use it, so the two agree on when a
// detected analytics SDK is a tracking problem.
package adid

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// UsagePattern matches source that reads the advertising identifier or links
// the AdSupport framework directly.
var UsagePattern = regexp.MustCompile(`(?i)(ASIdentifierManager|advertisingIdentifier|advertising_?id(entifier)?\b|@import\s+AdSupport\b|import\s+AdSupport\b|<AdSupport/)`)

// NoAdIDTitle is the title both scanners give a downgraded ATT finding, so
// preflight merges them into one.
const NoAdIDTitle = "Analytics SDK without ATT: no advertising-identifier path found"

var (
	// The Firebase Analytics podspecs (and React Native Firebase's) check this
	// global with defined?, so any assignment selects the no-IDFA subspec.
	rePodfileWithoutAdID = regexp.MustCompile(`(?m)^\s*\$(RNFirebase|Firebase)AnalyticsWithoutAdIdSupport\s*=`)
	// Older Firebase releases resolve to an explicit WithoutAdIdSupport
	// subspec; SwiftPM projects link the WithoutAdIdSupport product.
	reLockWithoutAdID = regexp.MustCompile(`\b(FirebaseAnalytics|GoogleAppMeasurement)/WithoutAdIdSupport\b`)
	rePbxWithoutAdID  = regexp.MustCompile(`productName = "?FirebaseAnalyticsWithoutAdIdSupport"?;`)
	// The subspecs that bring in the IDFA reader. Matched exactly: the
	// WithoutAdIdSupport subspec name contains "AdIdSupport" too.
	reLockAdID = regexp.MustCompile(`\b(FirebaseAnalytics|GoogleAppMeasurement)/(AdIdSupport|IdentitySupport)\b`)
	rePbxAdID  = regexp.MustCompile(`\bAdSupport\.framework\b`)

	reTrackingFalse = regexp.MustCompile(`NSPrivacyTracking</key>\s*<false\s*/>`)
	reTrackingTrue  = regexp.MustCompile(`NSPrivacyTracking</key>\s*<true\s*/>`)
)

// ClearableSDKs are the tracking SDK names (as the privacy scan reports them)
// whose only tracking path is the advertising identifier, so building them
// without ad-ID support removes the ATT obligation. Ad networks and
// attribution SDKs are not in the list: they track by design.
var ClearableSDKs = map[string]bool{
	"Firebase Analytics": true,
	"Google Analytics":   true,
}

// Assess reports whether the project at root has no advertising-identifier
// path, and if so a sentence explaining why. privacyManifests are the contents
// of the app's PrivacyInfo.xcprivacy files; adIDInSource is whether the
// caller's own source walk matched UsagePattern.
//
// Every condition must hold: Firebase Analytics is built without ad-ID support,
// nothing links the ad-ID subspecs or AdSupport, at least one manifest
// declares NSPrivacyTracking false and none declares it true, and no source
// reads the identifier.
func Assess(root string, privacyManifests []string, adIDInSource bool) (string, bool) {
	if adIDInSource {
		return "", false
	}

	var withoutAdID string
	for _, dir := range []string{root, filepath.Join(root, "ios"), filepath.Join(root, "macos")} {
		rel := func(name string) string {
			r, err := filepath.Rel(root, filepath.Join(dir, name))
			if err != nil {
				return name
			}
			return filepath.ToSlash(r)
		}
		if data, err := os.ReadFile(filepath.Join(dir, "Podfile.lock")); err == nil {
			if reLockAdID.Match(data) {
				return "", false
			}
			if withoutAdID == "" && reLockWithoutAdID.Match(data) {
				withoutAdID = rel("Podfile.lock") + " resolves the WithoutAdIdSupport subspec"
			}
		}
		if data, err := os.ReadFile(filepath.Join(dir, "Podfile")); err == nil {
			if withoutAdID == "" && rePodfileWithoutAdID.Match(data) {
				withoutAdID = rel("Podfile") + " sets $FirebaseAnalyticsWithoutAdIdSupport"
			}
		}
		pbxprojs, _ := filepath.Glob(filepath.Join(dir, "*.xcodeproj", "project.pbxproj"))
		for _, p := range pbxprojs {
			data, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			if rePbxAdID.Match(data) {
				return "", false
			}
			if withoutAdID == "" && rePbxWithoutAdID.Match(data) {
				withoutAdID = "the Xcode project links FirebaseAnalyticsWithoutAdIdSupport"
			}
		}
	}
	if withoutAdID == "" {
		return "", false
	}

	declaredFalse := false
	for _, m := range privacyManifests {
		if reTrackingTrue.MatchString(m) {
			return "", false
		}
		if reTrackingFalse.MatchString(m) {
			declaredFalse = true
		}
	}
	if !declaredFalse {
		return "", false
	}

	return strings.Join([]string{
		"Firebase Analytics is built without ad-ID support (" + withoutAdID + ")",
		"PrivacyInfo.xcprivacy declares NSPrivacyTracking false",
		"and nothing links AdSupport or reads ASIdentifierManager",
	}, ", ") + ". Without the advertising identifier there is no IDFA access for ATT to gate.", true
}
