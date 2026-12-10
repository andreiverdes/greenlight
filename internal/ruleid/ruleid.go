// Package ruleid names every check outside the code scan's rule engine: the
// privacy scan, the IPA inspection, the local metadata checks and the Google
// Play scan. Each finding carries one of these ids, so .greenlight.yml can
// disable a check, override its severity, or ignore it for specific paths the
// same way it tunes a code scan rule.
//
// It is a leaf package so the config loader can validate ids against it
// without importing the scanners that emit them.
package ruleid

// Privacy scan.
const (
	PrivacyManifestMissing          = "privacy-manifest-missing"
	PrivacyRequiredReasonUndeclared = "privacy-required-reason-undeclared"
	PrivacyRequiredReasonNoManifest = "privacy-required-reason-no-manifest"
	PrivacyTrackingNoATT            = "privacy-tracking-no-att"
	PrivacyTrackingDeclaredNoSDK    = "privacy-tracking-declared-no-sdk"
)

// IPA inspection.
const (
	IPAInvalidStructure           = "ipa-invalid-structure"
	IPAInfoPlistMissing           = "ipa-info-plist-missing"
	IPAInfoPlistUnparseable       = "ipa-info-plist-unparseable"
	IPAVersionMissing             = "ipa-version-missing"
	IPADisplayNameMissing         = "ipa-display-name-missing"
	IPAATSDisabled                = "ipa-ats-disabled"
	IPAPurposeStringEmpty         = "ipa-purpose-string-empty"
	IPAPurposeStringVague         = "ipa-purpose-string-vague"
	IPABuildSDKUnknown            = "ipa-build-sdk-unknown"
	IPABuildSDKOutdated           = "ipa-build-sdk-outdated"
	IPAPrivacyManifestMissing     = "ipa-privacy-manifest-missing"
	IPAPrivacyManifestUnparseable = "ipa-privacy-manifest-unparseable"
	IPAPrivacyManifestEmpty       = "ipa-privacy-manifest-empty"
	IPAPrivacyTrackingUndeclared  = "ipa-privacy-tracking-undeclared"
	IPAPrivacyAPITypesUndeclared  = "ipa-privacy-api-types-undeclared"
	IPAPrivacyDataTypesUndeclared = "ipa-privacy-data-types-undeclared"
	IPALaunchStoryboardMissing    = "ipa-launch-storyboard-missing"
	IPAAppIconMissing             = "ipa-app-icon-missing"
	IPAAppIconUnverified          = "ipa-app-icon-unverified"
	IPAAppIconSizes               = "ipa-app-icon-sizes"
	IPASize                       = "ipa-size"
	IPAFrameworkPrivacyManifest   = "ipa-framework-privacy-manifest"
)

// Local metadata checks (app.json, Info.plist, privacy policy).
const (
	MetadataAppNameMissing       = "metadata-app-name-missing"
	MetadataDescriptionMissing   = "metadata-description-missing"
	MetadataVersionMissing       = "metadata-version-missing"
	MetadataBundleIDMissing      = "metadata-bundle-id-missing"
	MetadataBundleIDFormat       = "metadata-bundle-id-format"
	MetadataAppIconMissing       = "metadata-app-icon-missing"
	MetadataPurposeStringVague   = "metadata-purpose-string-vague"
	MetadataPurposeStringEmpty   = "metadata-purpose-string-empty"
	MetadataIOSConfigMissing     = "metadata-ios-config-missing"
	MetadataDisplayNameMissing   = "metadata-display-name-missing"
	MetadataPlaceholderValue     = "metadata-placeholder-value"
	MetadataPrivacyPolicyMissing = "metadata-privacy-policy-missing"
)

// Google Play scan.
const (
	PlayTargetSDK              = "play-target-sdk"
	PlayTargetSDKUnknown       = "play-target-sdk-unknown"
	PlayBillingVersion         = "play-billing-version"
	PlayBillingVersionUnknown  = "play-billing-version-unknown"
	PlayPermSMS                = "play-perm-sms"
	PlayPermCallLog            = "play-perm-call-log"
	PlayPermAllFiles           = "play-perm-all-files"
	PlayPermQueryAllPackages   = "play-perm-query-all-packages"
	PlayPermInstallPackages    = "play-perm-install-packages"
	PlayPermBackgroundLocation = "play-perm-background-location"
	PlayPermMedia              = "play-perm-media"
	PlayPermAccessibility      = "play-perm-accessibility"
	PlayPermOverlay            = "play-perm-overlay"
	PlayPermDeviceAdmin        = "play-perm-device-admin"
	PlayPermVPN                = "play-perm-vpn"
	PlayPermUsageStats         = "play-perm-usage-stats"
	PlayPermContacts           = "play-perm-contacts"
	PlayPermReadContacts37     = "play-perm-read-contacts-37"
	PlayPermManageContacts     = "play-perm-manage-contacts"
	PlayPermLocalNetwork       = "play-perm-local-network"
	PlayPermFineLocation       = "play-perm-fine-location"
	PlayPermFineLocation37     = "play-perm-fine-location-37"
	PlayFGSPermission          = "play-fgs-permission"
	PlayFGSTypePermission      = "play-fgs-type-permission"
	PlayFGSSpecialUse          = "play-fgs-special-use"
	PlayDebuggable             = "play-debuggable"
	PlayExportedMissing        = "play-exported-missing"
	PlayCleartextTraffic       = "play-cleartext-traffic"
	PlayAdIDPermission         = "play-ad-id-permission"
	PlayAccountDeletion        = "play-account-deletion"
	PlayManifestUnreadable     = "play-manifest-unreadable"
	PlayCoverageSkipped        = "play-coverage-skipped"
	Play64BitMissing           = "play-64bit-missing"
	Play16KBAlignment          = "play-16kb-alignment"
	Play16KBZipAlignment       = "play-16kb-zip-alignment"
	Play16KBRelro              = "play-16kb-relro"
)

// Scanner names the scanner that emits each id, which is also the "source" a
// preflight finding reports.
var scannerByID = func() map[string]string {
	m := map[string]string{}
	add := func(scanner string, ids ...string) {
		for _, id := range ids {
			m[id] = scanner
		}
	}
	add("privacy",
		PrivacyManifestMissing, PrivacyRequiredReasonUndeclared, PrivacyRequiredReasonNoManifest,
		PrivacyTrackingNoATT, PrivacyTrackingDeclaredNoSDK)
	add("ipa",
		IPAInvalidStructure, IPAInfoPlistMissing, IPAInfoPlistUnparseable, IPAVersionMissing,
		IPADisplayNameMissing, IPAATSDisabled, IPAPurposeStringEmpty, IPAPurposeStringVague,
		IPABuildSDKUnknown, IPABuildSDKOutdated, IPAPrivacyManifestMissing, IPAPrivacyManifestUnparseable,
		IPAPrivacyManifestEmpty, IPAPrivacyTrackingUndeclared, IPAPrivacyAPITypesUndeclared,
		IPAPrivacyDataTypesUndeclared, IPALaunchStoryboardMissing, IPAAppIconMissing,
		IPAAppIconUnverified, IPAAppIconSizes, IPASize, IPAFrameworkPrivacyManifest)
	add("metadata",
		MetadataAppNameMissing, MetadataDescriptionMissing, MetadataVersionMissing,
		MetadataBundleIDMissing, MetadataBundleIDFormat, MetadataAppIconMissing,
		MetadataPurposeStringVague, MetadataPurposeStringEmpty, MetadataIOSConfigMissing,
		MetadataDisplayNameMissing, MetadataPlaceholderValue, MetadataPrivacyPolicyMissing)
	add("playscan",
		PlayTargetSDK, PlayTargetSDKUnknown, PlayBillingVersion, PlayBillingVersionUnknown,
		PlayPermSMS, PlayPermCallLog, PlayPermAllFiles, PlayPermQueryAllPackages,
		PlayPermInstallPackages, PlayPermBackgroundLocation, PlayPermMedia, PlayPermAccessibility,
		PlayPermOverlay, PlayPermDeviceAdmin, PlayPermVPN, PlayPermUsageStats, PlayPermContacts,
		PlayPermReadContacts37, PlayPermManageContacts, PlayPermLocalNetwork, PlayPermFineLocation,
		PlayPermFineLocation37, PlayFGSPermission, PlayFGSTypePermission, PlayFGSSpecialUse,
		PlayDebuggable, PlayExportedMissing, PlayCleartextTraffic, PlayAdIDPermission,
		PlayAccountDeletion, PlayManifestUnreadable, PlayCoverageSkipped, Play64BitMissing,
		Play16KBAlignment, Play16KBZipAlignment, Play16KBRelro)
	return m
}()

// Scanner returns the scanner that emits id, and whether id is known.
func Scanner(id string) (string, bool) {
	s, ok := scannerByID[id]
	return s, ok
}
