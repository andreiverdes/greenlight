package playscan

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/RevylAI/greenlight/internal/ruleid"
)

// pageSize16KB is the alignment Google Play requires of native code so it can
// load on 16 KB page size devices.
const pageSize16KB = 16384

// ArchiveKind distinguishes the two upload formats.
type ArchiveKind string

const (
	KindAPK ArchiveKind = "APK"
	KindAAB ArchiveKind = "AAB"
)

// nativeLib is one shared library found in the archive.
type nativeLib struct {
	Path string
	ABI  string
	// SegmentAlign is the smallest alignment across the ELF LOAD segments.
	SegmentAlign uint64
	HasRelro     bool
	// RelroNotNeeded is set when the library has nothing for GNU_RELRO to
	// protect: no writable segment, or no dynamic relocations for the loader
	// to apply (Flutter's libapp.so, a Dart AOT snapshot, is one).
	RelroNotNeeded bool
	// The PT_DYNAMIC segment's file range, and whether any LOAD segment is
	// writable, which together decide RelroNotNeeded.
	dynOffset, dynSize      uint64
	hasDynamic, hasWritable bool
	// ZipOffset is where the entry's data begins in the archive, which must be
	// 16 KB aligned for the loader to map the library directly.
	ZipOffset int64
	Stored    bool
	ParseErr  error
}

// ScanArchive checks a built APK or AAB.
//
// The manifest inside a build is the merged one, so unlike a source scan this
// sees permissions contributed by library manifests. Every policy rule runs
// against it unchanged, plus the native code checks that only exist here.
func ScanArchive(archivePath string) (*ScanResult, error) {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return nil, fmt.Errorf("cannot open archive: %w", err)
	}
	defer zr.Close()

	kind, manifestEntry := classifyArchive(&zr.Reader)
	if kind == "" {
		return nil, fmt.Errorf("not an APK or AAB: no AndroidManifest.xml found in %s", archivePath)
	}

	result := &ScanResult{
		ProjectPath:  archivePath,
		ArchiveKind:  string(kind),
		ManifestPath: manifestEntry,
		IsArchive:    true,
		Findings:     []Finding{},
	}

	// A built archive carries no Gradle state, but the Play Billing Library
	// leaves its version behind in the packaged files. That covers apps that
	// get billing transitively through a plugin (Flutter's in_app_purchase,
	// React Native IAP), whose own Gradle files never name it.
	gradle := &GradleInfo{}
	billing := readArchiveBilling(&zr.Reader, kind)
	if billing.major > 0 {
		gradle.BillingVersion, gradle.BillingVersionRaw, gradle.BillingFile = billing.major, billing.raw, billing.file
	}

	var manifest *Manifest
	if manifestEntry != "" {
		data, err := readZipEntry(&zr.Reader, manifestEntry)
		if err != nil {
			return nil, fmt.Errorf("read manifest: %w", err)
		}
		switch kind {
		case KindAPK:
			manifest, err = DecodeBinaryXML(data)
		case KindAAB:
			manifest, err = DecodeProtoXML(data)
		}
		if err != nil {
			result.Findings = append(result.Findings, Finding{
				Severity: sevWarn,
				Policy:   "Scan coverage",
				Rule:     ruleid.PlayManifestUnreadable,
				Title:    "Could not decode the bundled AndroidManifest.xml",
				Detail: "The archive's manifest could not be decoded, so manifest-based policy checks were skipped: " + err.Error() +
					". Native code checks below are unaffected.",
				Fix:  "Run the scan against the project source as well, which reads the manifest before it is compiled.",
				File: manifestEntry,
			})
		}
	}

	if manifest != nil {
		result.PackageName = manifest.Package
		result.Permissions = manifest.AllPermissions()
		if manifest.UsesSDK != nil {
			result.TargetSDK = parseSDKInt(manifest.UsesSDK.TargetSDKVersion)
			result.MinSDK = parseSDKInt(manifest.UsesSDK.MinSDKVersion)
		}

		ctx := &ruleContext{
			manifest: manifest,
			// Rules reading the rest of the Gradle model cannot fire here.
			// That is a coverage gap rather than a pass, and
			// gradleOnlyCoverageFinding below says so instead of staying silent.
			gradle:       gradle,
			targetSDK:    result.TargetSDK,
			manifestFile: manifestEntry,
		}
		for _, rule := range allRules() {
			result.Findings = append(result.Findings, rule(ctx)...)
		}
	} else {
		// The billing check reads no manifest, so it still runs.
		result.Findings = append(result.Findings, rulePlayBillingVersion(&ruleContext{gradle: gradle})...)
	}

	if billing.major == 0 && billing.evidence != "" {
		result.Findings = append(result.Findings, Finding{
			Severity: sevWarn,
			Policy:   "Play Billing Library",
			Rule:     ruleid.PlayBillingVersionUnknown,
			Title:    "Play Billing Library is bundled but its version could not be read",
			Detail: "The archive contains Play Billing Library code (" + billing.evidence + ") but no billing.properties or " +
				"META-INF/com.android.billingclient_billing.version naming its version, so the support window could not be checked. " +
				fmt.Sprintf("Versions 7 and below can no longer be published, and version 8 loses support on %s.", billing8Deadline.Format("January 2, 2006")),
			Fix:  fmt.Sprintf("Confirm the resolved com.android.billingclient:billing version (./gradlew :app:dependencies, or the in_app_purchase_android / IAP plugin's changelog) is %d or higher.", currentBillingMajor),
			Doc:  docBillingDeprecat,
			File: billing.file,
		})
	}

	// The Gradle-only gap exists whether or not the manifest decoded, so this
	// sits outside the block above.
	result.Findings = append(result.Findings, gradleOnlyCoverageFinding(archivePath, billing.found()))

	libs := collectNativeLibs(&zr.Reader, kind)
	result.NativeLibCount = len(libs)
	result.Findings = append(result.Findings, checkPageAlignment(libs, kind)...)

	// ABI parity is a property of the whole app. A config split legitimately
	// carries one ABI, so running the rule against it would report a violation
	// that does not exist in the release it belongs to.
	isSplit := manifest != nil && strings.TrimSpace(manifest.Split) != ""
	if !isSplit {
		result.Findings = append(result.Findings, check64BitParity(libs)...)
	}

	return result, nil
}

// gradleOnlyCoverageFinding names the checks an artifact scan cannot perform.
// Ads-SDK and auth-SDK detection read the Gradle model, which a built archive
// does not carry. The Play Billing version is read from the archive when the
// library left a version file or code behind; otherwise it joins the gap.
// Reporting the gap keeps a clean artifact scan from reading as a clean scan
// of everything.
func gradleOnlyCoverageFinding(archivePath string, billingCovered bool) Finding {
	skipped := "ads-SDK detection (the AD_ID permission check) and auth-SDK detection (the account-deletion requirement)"
	if !billingCovered {
		skipped = "Play Billing Library version (the archive has no billing.properties or billing version file), " + skipped
	}
	return Finding{
		Severity: sevInfo,
		Policy:   "Scan coverage",
		Rule:     ruleid.PlayCoverageSkipped,
		Title:    "Dependency-based checks were skipped for this artifact",
		Detail: "A built archive carries no Gradle state, so these source-only checks did not run: " + skipped +
			". Manifest, permission, and native code checks all ran normally.",
		Fix:  "Run `greenlight playscan .` against the project source as well. The two scans are complementary: source sees dependencies, the artifact sees the merged manifest.",
		File: archivePath,
	}
}

// archiveBilling is what a built archive reveals about the Play Billing Library.
type archiveBilling struct {
	major int
	raw   string
	// file is the entry the version (or the evidence) came from.
	file string
	// evidence describes billing code found without a version file.
	evidence string
}

func (b archiveBilling) found() bool { return b.major > 0 || b.evidence != "" }

// billingVersionEntries lists where the Play Billing Library records its
// version in a build, in order of preference. AGP copies java resources into
// the APK root, which an AAB keeps under base/root/. billing.properties
// ("version=7.1.1") is what real builds carry; the META-INF version file is
// the AndroidX convention, kept as a fallback.
var billingVersionEntries = map[ArchiveKind][]string{
	KindAPK: {"billing.properties", "META-INF/com.android.billingclient_billing.version"},
	KindAAB: {"base/root/billing.properties", "base/root/META-INF/com.android.billingclient_billing.version"},
}

// readArchiveBilling finds the bundled Play Billing Library version. Without a
// version file it falls back to evidence that the library is present at all:
// its resources, or its classes in the dex files.
func readArchiveBilling(zr *zip.Reader, kind ArchiveKind) archiveBilling {
	for _, name := range billingVersionEntries[kind] {
		data, err := readZipEntry(zr, name)
		if err != nil {
			continue
		}
		raw := parseBillingVersionFile(name, data)
		if major, err := strconv.Atoi(strings.SplitN(raw, ".", 2)[0]); err == nil && major > 0 {
			return archiveBilling{major: major, raw: raw, file: name}
		}
	}

	for _, f := range zr.File {
		if strings.Contains(f.Name, "res/") && strings.HasPrefix(path.Base(f.Name), "com_android_billingclient_") {
			return archiveBilling{evidence: "resource " + f.Name, file: f.Name}
		}
	}
	// Dex files are decompressed in full to search them, so a shared budget
	// keeps a crafted archive from inflating without bound.
	needle := []byte("Lcom/android/billingclient/")
	budget := int64(dexReadBudget)
	for _, f := range zr.File {
		if budget <= 0 {
			break
		}
		if !isDexEntry(f.Name, kind) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(rc, budget))
		rc.Close()
		budget -= int64(len(data))
		if err == nil && bytes.Contains(data, needle) {
			return archiveBilling{evidence: "com.android.billingclient classes in " + f.Name, file: f.Name}
		}
	}
	return archiveBilling{}
}

// dexReadBudget caps the decompressed dex bytes searched for billing classes.
// A large multidex app is well under it.
const dexReadBudget = 256 << 20

// parseBillingVersionFile extracts the version string. billing.properties is a
// properties file with a version= line; the META-INF file holds the bare
// version.
func parseBillingVersionFile(name string, data []byte) string {
	if path.Ext(name) != ".properties" {
		return strings.TrimSpace(string(data))
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		key, value, ok := strings.Cut(sc.Text(), "=")
		if ok && strings.TrimSpace(key) == "version" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// isDexEntry reports whether name is a dex file: classes*.dex at the APK root,
// or <module>/dex/classes*.dex in a bundle.
func isDexEntry(name string, kind ArchiveKind) bool {
	if !strings.HasSuffix(name, ".dex") || !strings.HasPrefix(path.Base(name), "classes") {
		return false
	}
	if kind == KindAAB {
		parts := strings.Split(name, "/")
		return len(parts) == 3 && parts[1] == "dex"
	}
	return !strings.Contains(name, "/")
}

// abi64For maps each 32-bit ABI Play recognises to the 64-bit ABI that must
// ship alongside it.
var abi64For = map[string]string{
	"armeabi-v7a": "arm64-v8a",
	"x86":         "x86_64",
}

// check64BitParity enforces Google Play's 64-bit requirement: an app that ships
// a 32-bit native ABI must ship the matching 64-bit ABI too. An app with no
// native code is unaffected, as is one that is already 64-bit only.
func check64BitParity(libs []nativeLib) []Finding {
	if len(libs) == 0 {
		return nil
	}

	libsByABI := make(map[string]map[string]bool)
	for _, lib := range libs {
		if libsByABI[lib.ABI] == nil {
			libsByABI[lib.ABI] = make(map[string]bool)
		}
		libsByABI[lib.ABI][path.Base(lib.Path)] = true
	}

	var missingABIs, partialGaps []string
	for abi32, abi64 := range abi64For {
		libs32 := libsByABI[abi32]
		if len(libs32) == 0 {
			continue
		}
		libs64 := libsByABI[abi64]
		if len(libs64) == 0 {
			missingABIs = append(missingABIs, fmt.Sprintf("%s is present with no %s", abi32, abi64))
			continue
		}

		var missingLibs []string
		for name := range libs32 {
			if !libs64[name] {
				missingLibs = append(missingLibs, name)
			}
		}
		if len(missingLibs) > 0 {
			sort.Strings(missingLibs)
			partialGaps = append(partialGaps, fmt.Sprintf(
				"%s -> %s: %s", abi32, abi64, strings.Join(missingLibs, ", "),
			))
		}
	}
	sort.Strings(missingABIs)
	sort.Strings(partialGaps)

	var findings []Finding
	if len(missingABIs) > 0 {
		findings = append(findings, Finding{
			Severity: sevCritical,
			Policy:   "64-bit requirement",
			Rule:     ruleid.Play64BitMissing,
			Title:    "32-bit native code ships without its 64-bit counterpart",
			Detail: "Google Play requires every app with native code to provide a 64-bit library for each 32-bit ABI it supports. " +
				strings.Join(missingABIs, "; ") + ". Play rejects a bundle that carries only 32-bit native code for an ABI.",
			Fix: "Add the 64-bit ABIs to your NDK build (abiFilters or ndk.abiFilters), rebuild, and confirm every dependency ships 64-bit libraries too. " +
				"Dropping the 32-bit ABI entirely also satisfies the requirement.",
			Doc: doc64Bit,
		})
	}
	if len(partialGaps) > 0 {
		findings = append(findings, Finding{
			Severity: sevHigh,
			Policy:   "64-bit requirement",
			Rule:     ruleid.Play64BitMissing,
			Title:    "32-bit native libraries are missing 64-bit builds",
			Detail: "These 32-bit libraries have no matching build in the corresponding 64-bit ABI: " +
				strings.Join(partialGaps, "; ") + ". Calling System.loadLibrary for one of them on a 64-bit-only device fails with UnsatisfiedLinkError.",
			Fix: "Build each named library for the corresponding 64-bit ABI, or remove its 32-bit build if that ABI is no longer supported.",
			Doc: doc64Bit,
		})
	}
	return findings
}

// classifyArchive determines the format and locates the manifest entry.
func classifyArchive(zr *zip.Reader) (ArchiveKind, string) {
	var hasBundleLayout bool
	for _, f := range zr.File {
		switch f.Name {
		case "AndroidManifest.xml":
			return KindAPK, f.Name
		case "base/manifest/AndroidManifest.xml":
			hasBundleLayout = true
		}
	}
	if hasBundleLayout {
		return KindAAB, "base/manifest/AndroidManifest.xml"
	}
	return "", ""
}

func readZipEntry(zr *zip.Reader, name string) ([]byte, error) {
	for _, f := range zr.File {
		if f.Name != name {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		return io.ReadAll(io.LimitReader(rc, 32<<20))
	}
	return nil, fmt.Errorf("entry not found: %s", name)
}

// elfHeaderWindow is how much of each library is read: the ELF header and the
// program header table, which is all the alignment checks need. Linkers place
// the program headers right after the 64-byte ELF header.
const elfHeaderWindow = 64 << 10

// nativeReadBudget caps the decompressed bytes read across every library, so a
// crafted archive with many entries cannot make the scan inflate gigabytes.
const nativeReadBudget = 64 << 20

// relroProbeBudget caps the decompressed bytes inflated, across every library,
// to reach a dynamic section beyond the header window. Only arm64 libraries
// without GNU_RELRO are probed, so this is rarely touched.
const relroProbeBudget = 256 << 20

// collectNativeLibs finds every packaged .so and reads what the alignment
// checks need. Both archive layouts are handled.
//
// An APK holds native code at lib/<abi>/. An AAB holds it at <module>/lib/<abi>/,
// and a bundle has one module directory per feature module on top of "base", so
// scanning only base/ misses native code that ships in a feature module.
func collectNativeLibs(zr *zip.Reader, kind ArchiveKind) []nativeLib {
	var libs []nativeLib
	budget := nativeReadBudget
	probeBudget := int64(relroProbeBudget)
	for _, f := range zr.File {
		if !strings.HasSuffix(f.Name, ".so") {
			continue
		}
		prefix, ok := nativeLibPrefix(f.Name, kind)
		if !ok {
			continue
		}
		lib := nativeLib{
			Path:   f.Name,
			ABI:    abiFromPath(f.Name, prefix),
			Stored: f.Method == zip.Store,
		}
		if off, err := f.DataOffset(); err == nil {
			lib.ZipOffset = off
		}
		if budget <= 0 {
			lib.ParseErr = fmt.Errorf("skipped: native library read budget of %d bytes exhausted", nativeReadBudget)
			libs = append(libs, lib)
			continue
		}

		rc, err := f.Open()
		if err != nil {
			lib.ParseErr = err
			libs = append(libs, lib)
			continue
		}
		data, err := io.ReadAll(io.LimitReader(rc, int64(min(elfHeaderWindow, budget))))
		rc.Close()
		budget -= len(data)
		if err != nil {
			lib.ParseErr = err
			libs = append(libs, lib)
			continue
		}
		readELFAlignment(&lib, data)
		if lib.ParseErr == nil && !lib.HasRelro && lib.ABI == "arm64-v8a" {
			lib.RelroNotNeeded = relroNotNeeded(f, &lib, data, &probeBudget)
		}
		libs = append(libs, lib)
	}

	sort.Slice(libs, func(i, j int) bool { return libs[i].Path < libs[j].Path })
	return libs
}

// nativeLibPrefix reports the "<...>lib/" prefix a packaged .so sits under, and
// whether the entry is native code at all. For an AAB any top-level module
// qualifies, so feature-module native code is scanned alongside base/.
func nativeLibPrefix(name string, kind ArchiveKind) (string, bool) {
	if kind != KindAAB {
		if strings.HasPrefix(name, "lib/") {
			return "lib/", true
		}
		return "", false
	}
	// <module>/lib/<abi>/<file>.so
	slash := strings.Index(name, "/")
	if slash <= 0 {
		return "", false
	}
	prefix := name[:slash+1] + "lib/"
	if !strings.HasPrefix(name, prefix) {
		return "", false
	}
	return prefix, true
}

func abiFromPath(name, prefix string) string {
	rest := strings.TrimPrefix(name, prefix)
	if i := strings.Index(rest, "/"); i > 0 {
		return rest[:i]
	}
	return path.Dir(rest)
}

// ELF program header types and dynamic tags the 16 KB checks read.
const (
	ptLoad      = 1
	ptDynamic   = 2
	ptGNURelro  = 0x6474e552
	pfWrite     = 2
	elfClass32  = 1
	elfClass64  = 2
	elfDataLSB  = 1
	elfDataMSB  = 2
	elfIdentLen = 16
)

// relocSizeTags are the dynamic tags giving the size of a relocation table
// (plus DT_TEXTREL, which marks relocations against read-only segments). Any
// of them with a non-zero value means the loader writes relocated data that
// GNU_RELRO exists to re-protect.
var relocSizeTags = map[uint64]bool{
	2:          true, // DT_PLTRELSZ
	8:          true, // DT_RELASZ
	18:         true, // DT_RELSZ
	22:         true, // DT_TEXTREL
	35:         true, // DT_RELRSZ
	0x60000010: true, // DT_ANDROID_RELSZ
	0x60000012: true, // DT_ANDROID_RELASZ
	0x6fffe001: true, // DT_ANDROID_RELRSZ
}

// readELFAlignment records the minimum LOAD segment alignment and whether the
// library has GNU_RELRO, both of which the 16 KB requirement depends on. It
// parses only the ELF header and program header table from data, the start of
// the file, so the rest of the library never has to be decompressed.
func readELFAlignment(lib *nativeLib, data []byte) {
	if len(data) < elfIdentLen || string(data[:4]) != "\x7fELF" {
		lib.ParseErr = fmt.Errorf("not an ELF file")
		return
	}
	var bo binary.ByteOrder
	switch data[5] {
	case elfDataLSB:
		bo = binary.LittleEndian
	case elfDataMSB:
		bo = binary.BigEndian
	default:
		lib.ParseErr = fmt.Errorf("unknown ELF data encoding %d", data[5])
		return
	}

	// Offsets of e_phoff, e_phentsize, e_phnum and, within a program header,
	// p_flags, p_offset, p_filesz and p_align, for each ELF class.
	var phoff uint64
	var phentsize, phnum, flagsOff, offsetOff, fileszOff, alignOff, minEntSize int
	switch data[4] {
	case elfClass64:
		if len(data) < 64 {
			lib.ParseErr = fmt.Errorf("truncated ELF header")
			return
		}
		phoff = bo.Uint64(data[32:40])
		phentsize, phnum = int(bo.Uint16(data[54:56])), int(bo.Uint16(data[56:58]))
		flagsOff, offsetOff, fileszOff, alignOff, minEntSize = 4, 8, 32, 48, 56
	case elfClass32:
		if len(data) < 52 {
			lib.ParseErr = fmt.Errorf("truncated ELF header")
			return
		}
		phoff = uint64(bo.Uint32(data[28:32]))
		phentsize, phnum = int(bo.Uint16(data[42:44])), int(bo.Uint16(data[44:46]))
		flagsOff, offsetOff, fileszOff, alignOff, minEntSize = 24, 4, 16, 28, 32
	default:
		lib.ParseErr = fmt.Errorf("unknown ELF class %d", data[4])
		return
	}
	if phentsize < minEntSize {
		lib.ParseErr = fmt.Errorf("ELF program header size %d too small", phentsize)
		return
	}
	if phoff > uint64(len(data)) || uint64(phnum*phentsize) > uint64(len(data))-phoff {
		lib.ParseErr = fmt.Errorf("ELF program headers lie outside the first %d bytes", len(data))
		return
	}

	is64 := data[4] == elfClass64
	word := func(ph []byte, off int) uint64 {
		if is64 {
			return bo.Uint64(ph[off : off+8])
		}
		return uint64(bo.Uint32(ph[off : off+4]))
	}

	var minAlign uint64
	for i := range phnum {
		ph := data[int(phoff)+i*phentsize:]
		switch bo.Uint32(ph[0:4]) {
		case ptLoad:
			if align := word(ph, alignOff); minAlign == 0 || align < minAlign {
				minAlign = align
			}
			if bo.Uint32(ph[flagsOff:flagsOff+4])&pfWrite != 0 {
				lib.hasWritable = true
			}
		case ptDynamic:
			lib.hasDynamic = true
			lib.dynOffset, lib.dynSize = word(ph, offsetOff), word(ph, fileszOff)
		case ptGNURelro:
			lib.HasRelro = true
		}
	}
	lib.SegmentAlign = minAlign
}

// relroNotNeeded reports whether a library without GNU_RELRO has nothing for
// it to protect. A library with no writable LOAD segment, or no dynamic
// section, has no relocated data. Otherwise the dynamic section decides: no
// relocation table means the loader never writes the writable segment, as in
// Flutter's libapp.so, whose only writable page holds the dynamic section.
//
// data is the start of the file already read; the dynamic section usually
// lies past it, at the end of the library, so the entry is re-opened and
// inflated up to it within probeBudget. Any failure answers false, keeping the
// finding.
func relroNotNeeded(f *zip.File, lib *nativeLib, data []byte, probeBudget *int64) bool {
	if !lib.hasWritable || !lib.hasDynamic {
		return true
	}
	const maxDynamic = 64 << 10
	if lib.dynSize == 0 || lib.dynSize > maxDynamic {
		return false
	}
	var dyn []byte
	if lib.dynOffset <= uint64(len(data)) && lib.dynSize <= uint64(len(data))-lib.dynOffset {
		dyn = data[lib.dynOffset : lib.dynOffset+lib.dynSize]
	} else {
		budget := uint64(max(*probeBudget, 0))
		if lib.dynOffset >= budget || lib.dynSize > budget-lib.dynOffset {
			return false
		}
		rc, err := f.Open()
		if err != nil {
			return false
		}
		defer rc.Close()
		skipped, err := io.CopyN(io.Discard, rc, int64(lib.dynOffset))
		*probeBudget -= skipped
		if err != nil {
			return false
		}
		dyn = make([]byte, lib.dynSize)
		n, err := io.ReadFull(rc, dyn)
		*probeBudget -= int64(n)
		if err != nil {
			return false
		}
	}

	bo := binary.ByteOrder(binary.LittleEndian)
	if data[5] == elfDataMSB {
		bo = binary.BigEndian
	}
	entSize := 8
	if data[4] == elfClass64 {
		entSize = 16
	}
	for off := 0; off+entSize <= len(dyn); off += entSize {
		var tag, val uint64
		if entSize == 16 {
			tag, val = bo.Uint64(dyn[off:]), bo.Uint64(dyn[off+8:])
		} else {
			tag, val = uint64(bo.Uint32(dyn[off:])), uint64(bo.Uint32(dyn[off+4:]))
		}
		if tag == 0 { // DT_NULL ends the table
			return true
		}
		if relocSizeTags[tag] && (val > 0 || tag == 22) {
			return false
		}
	}
	return true
}

// checkPageAlignment produces the 16 KB page size findings.
//
// Only arm64-v8a is assessed for the requirement itself: 16 KB page size
// devices are 64-bit ARM, so a 32-bit library being 4 KB aligned is not a
// violation and reporting it would be noise.
func checkPageAlignment(libs []nativeLib, kind ArchiveKind) []Finding {
	if len(libs) == 0 {
		return nil
	}

	var unaligned, missingRelro, badZipOffset []string
	for _, lib := range libs {
		if lib.ABI != "arm64-v8a" {
			continue
		}
		if lib.ParseErr != nil {
			continue
		}
		if lib.SegmentAlign > 0 && lib.SegmentAlign < pageSize16KB {
			unaligned = append(unaligned, fmt.Sprintf("%s (align %s)", path.Base(lib.Path), formatAlign(lib.SegmentAlign)))
		}
		if !lib.HasRelro && !lib.RelroNotNeeded {
			missingRelro = append(missingRelro, path.Base(lib.Path))
		}
		// Zip alignment only applies to an APK, where the loader maps the
		// library straight out of the archive. An AAB is repackaged by Play,
		// so its entry offsets say nothing about the delivered APK.
		if kind == KindAPK && lib.Stored && lib.ZipOffset%pageSize16KB != 0 {
			badZipOffset = append(badZipOffset, path.Base(lib.Path))
		}
	}

	var findings []Finding

	if len(unaligned) > 0 {
		findings = append(findings, Finding{
			Severity: sevCritical,
			Policy:   "16 KB page size",
			Rule:     ruleid.Play16KBAlignment,
			Title:    "Native libraries are not 16 KB aligned",
			Detail: fmt.Sprintf(
				"Google Play requires apps targeting Android 15 and above to support 16 KB page sizes, and these arm64-v8a libraries have LOAD segments aligned below 16384 bytes: %s. "+
					"On a 16 KB page size device the app fails to load them and crashes at startup.",
				strings.Join(truncateList(unaligned, 6), ", ")),
			Fix: "Rebuild with AGP 8.5.1+ and NDK r28+, or add -Wl,-z,max-page-size=16384 to the linker flags. Prebuilt dependencies must be updated to a 16 KB compatible release.",
			Doc: docPageSizes,
		})
	}

	if len(badZipOffset) > 0 {
		findings = append(findings, Finding{
			Severity: sevHigh,
			Policy:   "16 KB page size",
			Rule:     ruleid.Play16KBZipAlignment,
			Title:    "Uncompressed native libraries are not 16 KB zip-aligned",
			Detail: fmt.Sprintf(
				"These libraries are stored uncompressed but do not begin on a 16384-byte boundary in the archive: %s. "+
					"The loader maps them straight out of the APK, so a misaligned offset defeats 16 KB support even when the ELF segments themselves are aligned.",
				strings.Join(truncateList(badZipOffset, 6), ", ")),
			Fix: "Repackage with zipalign -P 16 4, or let AGP 8.5.1+ handle it.",
			Doc: docPageSizes,
		})
	}

	if len(missingRelro) > 0 {
		findings = append(findings, Finding{
			Severity: sevWarn,
			Policy:   "16 KB page size",
			Rule:     ruleid.Play16KBRelro,
			Title:    "Native libraries are missing GNU_RELRO",
			Detail: fmt.Sprintf(
				"These libraries have dynamic relocations but no GNU_RELRO segment: %s. Combining a RELRO-enabled section with a non-RELRO one on the same page crashes the app on 16 KB devices.",
				strings.Join(truncateList(missingRelro, 6), ", ")),
			Fix: "Rebuild with a current NDK, which emits GNU_RELRO by default.",
			Doc: docPageSizes,
		})
	}

	return findings
}

func formatAlign(align uint64) string {
	switch align {
	case 4096:
		return "4 KB"
	case 8192:
		return "8 KB"
	case 16384:
		return "16 KB"
	case 65536:
		return "64 KB"
	}
	return fmt.Sprintf("%d bytes", align)
}

func truncateList(items []string, max int) []string {
	if len(items) <= max {
		return items
	}
	out := append([]string{}, items[:max]...)
	return append(out, fmt.Sprintf("and %d more", len(items)-max))
}
