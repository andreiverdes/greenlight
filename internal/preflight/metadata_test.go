package preflight

import (
	"path/filepath"
	"testing"
)

const runnerPbxproj = `// !$*UTF8*$!
{
	objects = {
		97C147061CF9000F007C117D /* Debug */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				INFOPLIST_FILE = Runner/Info.plist;
				LD_RUNPATH_SEARCH_PATHS = (
					"$(inherited)",
					"@executable_path/Frameworks",
				);
				PRODUCT_BUNDLE_IDENTIFIER = com.example.app;
			};
			name = Debug;
		};
		331C8088294A63A400263BE5 /* Debug */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				GENERATE_INFOPLIST_FILE = YES;
				PRODUCT_BUNDLE_IDENTIFIER = com.example.app.RunnerTests;
			};
			name = Debug;
		};
	};
}
`

const runnerPlist = `<plist><dict>
	<key>CFBundleDisplayName</key>
	<string>Example</string>
	<key>CFBundleIdentifier</key>
	<string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
</dict></plist>`

// The app's Info.plist is the one its Xcode target names. Flutter's build
// cache holds App.framework.dSYM plists (bundle id com.apple.xcode.dsym.*, no
// display name) that must not be read as the app's.
func TestMetadataReadsTheTargetsInfoPlist(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, root, "ios/Runner.xcodeproj/project.pbxproj", runnerPbxproj)
	mustWrite(t, root, "ios/Runner/Info.plist", runnerPlist)
	dsym := `<plist><dict><key>CFBundleIdentifier</key><string>com.apple.xcode.dsym.App.framework</string></dict></plist>`
	mustWrite(t, root, ".dart_tool/flutter_build/abc/arm64/App.framework.dSYM/Contents/Info.plist", dsym)
	mustWrite(t, root, "build/ios/Release-iphoneos/Flutter.framework/Info.plist", dsym)
	mustWrite(t, root, "ios/Pods/Target Support Files/Pods-Runner/Info.plist", dsym)

	findings, meta := CheckLocalMetadata(root)
	for _, f := range findings {
		if f.Rule == "metadata-display-name-missing" {
			t.Errorf("display name reported missing from %s", f.File)
		}
	}
	if meta.BundleID != "com.example.app" {
		t.Errorf("BundleID = %q, want the target's com.example.app", meta.BundleID)
	}
	if meta.AppName != "Example" {
		t.Errorf("AppName = %q, want Example", meta.AppName)
	}
}

// Without an Xcode project the source tree is searched, still skipping build
// outputs.
func TestMetadataFallbackSkipsBuildOutputs(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, root, ".dart_tool/flutter_build/abc/arm64/App.framework.dSYM/Contents/Info.plist", "<plist><dict/></plist>")
	mustWrite(t, root, "ios/.symlinks/plugins/foo/ios/Info.plist", "<plist><dict/></plist>")
	mustWrite(t, root, "MyApp/Info.plist", runnerPlist)

	got := findInfoPlists(root)
	if len(got) != 1 || got[0].path != filepath.Join(root, "MyApp", "Info.plist") {
		t.Fatalf("findInfoPlists = %+v, want only MyApp/Info.plist", got)
	}
}
