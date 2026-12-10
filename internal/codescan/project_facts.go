package codescan

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/RevylAI/greenlight/internal/adid"
)

// applyProjectFacts re-grades "missing safeguard" findings whose obligation
// depends on what else the project does, which a single matching line cannot
// tell:
//
//   - missing-att: an analytics SDK built without ad-ID support, in an app that
//     declares no tracking and never touches the advertising identifier, has
//     nothing for ATT to gate.
//   - iap-no-restore: Restore Purchases is required for non-consumables and
//     subscriptions; consumables cannot be restored.
//
// Both drop to INFO with the reason, rather than disappearing, so the decision
// stays visible in the report.
func (s *Scanner) applyProjectFacts(files []FileContext, findings []Finding) []Finding {
	for i := range findings {
		f := &findings[i]
		switch f.Rule {
		case "missing-att":
			if anyCodeLine(files, attLanguages, attTrackingPatterns...) {
				continue // an SDK that tracks by design is present
			}
			adIDInSource := anyCodeLine(files, attLanguages, adid.UsagePattern)
			if reason, ok := adid.Assess(s.root, privacyManifests(files), adIDInSource); ok {
				f.Severity = SeverityInfo
				f.Title = adid.NoAdIDTitle
				f.Detail = reason
				f.Fix = "No ATT prompt is needed while this holds. Add ATT before enabling ad-ID support, linking AdSupport, or adding an ads SDK."
			}
		case "iap-no-restore":
			if anyCodeLine(files, iapLanguages, iapConsumablePattern) && !anyCodeLine(files, iapLanguages, iapRestorablePattern) {
				f.Severity = SeverityInfo
				f.Title = "Consumable-only in-app purchases without a restore button"
				f.Detail = "Only consumable purchases were found. Guideline 3.1.1 requires a restore mechanism for non-consumable products and auto-renewable subscriptions; consumables cannot be restored."
				f.Fix = "Add a 'Restore Purchases' button before selling a non-consumable product or a subscription."
			}
		}
	}
	return findings
}

// anyCodeLine reports whether a non-comment line of a file in one of langs
// matches any of patterns.
func anyCodeLine(files []FileContext, langs []string, patterns ...*regexp.Regexp) bool {
	for _, fc := range files {
		if !slices.Contains(langs, fc.Language) {
			continue
		}
		for _, line := range fc.Lines {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") {
				continue
			}
			for _, p := range patterns {
				if p.MatchString(line) {
					return true
				}
			}
		}
	}
	return false
}

// privacyManifests returns the contents of every scanned PrivacyInfo.xcprivacy.
func privacyManifests(files []FileContext) []string {
	var out []string
	for _, fc := range files {
		if strings.EqualFold(filepath.Base(fc.RelPath), "PrivacyInfo.xcprivacy") {
			out = append(out, strings.Join(fc.Lines, "\n"))
		}
	}
	return out
}
