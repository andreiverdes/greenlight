// Package srcwalk holds the directory and file filters every source walker
// shares, so the code scan, the privacy scan and the metadata checks agree on
// what is the developer's source and what is a dependency, a build output, or
// generated code.
package srcwalk

import "strings"

// skipDirNames are dependency, VCS, build-output and tool-cache directories.
// Their contents were not written by the developer, and build outputs carry
// copies (dSYMs, framework Info.plists, merged manifests) that would otherwise
// be reported as if they were the app's own.
var skipDirNames = map[string]bool{
	"node_modules": true,
	".git":         true,
	"Pods":         true,
	"build":        true,
	"dist":         true,
	".expo":        true,
	"DerivedData":  true,
	".next":        true,
	"vendor":       true,
	// Flutter: the build cache (which holds App.framework.dSYM bundles) and
	// the plugin symlink farms under ios/ and macos/.
	".dart_tool": true,
	".symlinks":  true,
	// SwiftPM's build directory.
	".build": true,
}

// skipDirSuffixes are bundle types that only exist as build products.
var skipDirSuffixes = []string{".dSYM", ".xcarchive"}

// SkipDir reports whether a walker should not descend into a directory with
// this base name.
func SkipDir(name string) bool {
	if skipDirNames[name] {
		return true
	}
	for _, s := range skipDirSuffixes {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	return false
}

// IsGenerated reports whether a file with this base name is tool-generated
// source. Flutter regenerates GeneratedPluginRegistrant on every build; it
// references every plugin's native class whether or not the app uses the
// feature, so matching it says nothing about the app's own code.
func IsGenerated(name string) bool {
	stem := name
	if i := strings.LastIndexByte(name, '.'); i > 0 {
		stem = name[:i]
	}
	return stem == "GeneratedPluginRegistrant" || stem == "generated_plugin_registrant"
}
