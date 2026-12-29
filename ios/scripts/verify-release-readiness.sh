#!/bin/bash

# ============================================================================
# Pre-Release Security & Readiness Verification Script
# ============================================================================
# Usage:
#   ./scripts/verify-release-readiness.sh
#   ./scripts/verify-release-readiness.sh --with-build
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
PROJECT_ROOT="$( cd "$SCRIPT_DIR/.." && pwd )"
cd "$PROJECT_ROOT"

WITH_BUILD=0
if [[ "${1:-}" == "--with-build" ]]; then
    WITH_BUILD=1
fi

fail() {
    echo "❌ FAIL: $1" >&2
    exit 1
}

pass() {
    echo "✅ OK: $1"
}

echo "🔒 Starting pre-release readiness checks..."

# 1. Libbox.xcframework slices & gitignore
for slice in ios-arm64 ios-arm64-simulator ios-arm64-maccatalyst; do
    if [[ ! -d "Frameworks/Libbox.xcframework/$slice/Libbox.framework" ]]; then
        fail "Missing Libbox slice: $slice"
    fi
done
git check-ignore -q Frameworks/Libbox.xcframework/ || fail "Frameworks/Libbox.xcframework/ is NOT gitignored"
pass "Libbox.xcframework has all 3 slices and is gitignored"

# 2. ProfileRepository Release isolation guard
grep -q "#if !DEBUG" RelayBoxApp/Shared/Services/ProfileRepository.swift || fail "ProfileRepository.swift missing #if !DEBUG guard"
pass "ProfileRepository.swift retains #if !DEBUG Release isolation guard"

# 3. XPC startVPNTunnel must not pass plaintext password
if awk '/startVPNTunnel\(options:/{flag=1} flag{print} /\)/{flag=0}' RelayBoxApp/Shared/VPNManager.swift | grep -qi "password"; then
    fail "VPNManager.startVPNTunnel options reference password"
fi
if grep -q '"password"' RelayBoxApp/Shared/VPNManager.swift; then
    fail "VPNManager.swift contains literal password XPC key"
fi
pass "VPNManager.swift passes no plaintext password over XPC"

# 4. RelayBoxPacketTunnel & RelayBoxWidgets target isolation
if grep -rnE "ConfigManager|ProfileImportParser|ShareLinkParser|DeepLinkParser|TunnelCommandService|VPNAppIntents|KeychainSecretStore|RelayBoxRemoteClient|RelayBoxRemoteNodeStore|RelayBoxASN1SPKI|RelayBoxRemoteNode" RelayBoxPacketTunnel/; then
    fail "RelayBoxPacketTunnel references Main-App-only symbol"
fi
if [[ -d "RelayBoxWidgets" ]]; then
    if grep -rnE "ConfigManager|ProfileRepository|KeychainSecretStore|ShareLinkParser|ProfileImportParser|TunnelCommandService|RelayBoxRemoteClient|RelayBoxRemoteNodeStore|RelayBoxASN1SPKI|RelayBoxRemoteNode|Libbox" RelayBoxWidgets/; then
        fail "RelayBoxWidgets references Main-App-only or Libbox symbol"
    fi
fi
pass "RelayBoxPacketTunnel and RelayBoxWidgets target boundaries are clean"

# 5. Sensitive logging check on critical files
if grep -rnE "RBLogger\..*(wgPrivateKey|wgPreSharedKey|warpPrivateKey|clientId|privateKey|secretStore|exitIP|password|uuid|realityPublicKey|shareLink|url\.absoluteString|totpCode|csrfToken|cookie)" \
    RelayBoxApp/Shared/ShareLinkParser.swift \
    RelayBoxApp/Shared/ProfileImportParser.swift \
    RelayBoxApp/Shared/SingBoxConfigBuilder.swift \
    RelayBoxApp/Shared/Services/TunnelCommandService.swift \
    RelayBoxApp/Shared/Services/KeychainSecretStore.swift \
    RelayBoxApp/Shared/Services/ProfileRepository.swift \
    RelayBoxApp/Shared/Services/WARPRegistrationService.swift \
    RelayBoxApp/Shared/Services/ExitIPCheckService.swift \
    RelayBoxApp/Shared/Services/RelayBoxRemoteClient.swift \
    RelayBoxApp/Shared/Services/RelayBoxRemoteNodeStore.swift \
    RelayBoxApp/App/ConfigOptions/HiddifyConfigOptionsView.swift \
    RelayBoxApp/App/ShareServerSheetView.swift \
    RelayBoxApp/App/VPNAppIntents.swift \
    RelayBoxPacketTunnel/; then
    fail "Potential sensitive field found in RBLogger call"
fi
pass "Zero sensitive fields found in RBLogger calls"

# 6. Plist, scheme XML, and shell script syntax
plutil -lint RelayBoxApp/RelayBoxApp-Info.plist RelayBoxPacketTunnel/Info.plist RelayBoxWidgets/Info.plist >/dev/null || fail "Info.plist lint failed"
plutil -lint RelayBoxApp/Resources/*.lproj/Localizable.strings >/dev/null || fail "Localizable.strings lint failed"
xmllint --noout RelayBoxMobile.xcodeproj/xcshareddata/xcschemes/RelayBoxApp.xcscheme || fail "Scheme XML invalid"
for shfile in scripts/*.sh; do
    bash -n "$shfile" || fail "Shell syntax error in $shfile"
done
pass "Info.plist, all 7 Localizable.strings, scheme XML, and scripts/*.sh validated"

# 7. Localization key parity + format specifier parity + zero unused keys
python3 - <<'PY'
import glob, os, re, sys

def parse_strings(path):
    with open(path, encoding="utf-8") as f:
        return dict(re.findall(r'^"([^"]+)"\s*=\s*"((?:[^"\\]|\\.)*)";', f.read(), re.M))

def specifiers(text):
    return sorted(re.findall(r"%(?:@|lld|ld|d|f|s)", text))

en = parse_strings("RelayBoxApp/Resources/en.lproj/Localizable.strings")
errors = []
for path in sorted(glob.glob("RelayBoxApp/Resources/*.lproj/Localizable.strings")):
    lang = os.path.basename(os.path.dirname(path))
    data = parse_strings(path)
    missing = sorted(set(en) - set(data))
    extra = sorted(set(data) - set(en))
    if missing:
        errors.append(f"{lang}: missing {len(missing)} key(s): {missing[:5]}")
    if extra:
        errors.append(f"{lang}: extra {len(extra)} key(s): {extra[:5]}")
    for k, en_val in en.items():
        if k in data and specifiers(en_val) != specifiers(data[k]):
            errors.append(f"{lang}: format specifier mismatch for '{k}': en={specifiers(en_val)} vs {specifiers(data[k])}")

# Verified dynamic localization keys referenced via enum raw values or helper functions
dynamic_keys = {
    # ContentView.SidebarItem
    "home_tab", "proxies_tab", "config_options_tab", "remote_nodes_tab", "logs_and_monitor", "settings_tab", "about",
    # HiddifyProxiesView.ServerSortOrder
    "sort_latency", "sort_name", "sort_default",
    # AppThemeMode.localizationKey (HiddifyTheme.swift)
    "theme_system", "theme_light", "theme_dark", "theme_true_black",
    # TunnelCommandService NAT keys
    "nat_endpoint_independent", "nat_address_dependent", "nat_address_port_dependent", "nat_unknown",
}

# Verify every literal L/localizedString/NSLocalizedString/LocalizedStringKey reference exists in en.lproj
# and verify zero unused keys remain in en.lproj.
swift_missing = {}
used_keys = set(dynamic_keys)
swift_files = sorted(
    glob.glob("RelayBoxApp/**/*.swift", recursive=True)
    + glob.glob("RelayBoxWidgets/**/*.swift", recursive=True)
    + glob.glob("RelayBoxPacketTunnel/**/*.swift", recursive=True)
)
for path in swift_files:
    with open(path, encoding="utf-8") as f:
        text = f.read()
    for m in re.finditer(r'(?:\bL|\blocalizedString|NSLocalizedString|LocalizedStringKey)\(\s*"([^"]+)"', text):
        key = m.group(1)
        used_keys.add(key)
        if key not in en:
            swift_missing.setdefault(key, []).append(path)

if swift_missing:
    for key, files in sorted(swift_missing.items()):
        errors.append(f"Swift localization key \"{key}\" missing from en.lproj (used in {files[:3]})")

unused_keys = sorted(set(en) - used_keys)
if unused_keys:
    errors.append(f"en.lproj has {len(unused_keys)} unused key(s): {unused_keys[:10]}")

if errors:
    for e in errors:
        print(e, file=sys.stderr)
    sys.exit(1)
print(f"All 7 localizations have 100% key and format-specifier parity ({len(en)} keys), zero missing Swift L() keys, and zero unused keys")
PY
pass "7-language localization parity, format specifiers, Swift L() & zero unused keys verified"

# 8. Ensure WARP private key is never written to UserDefaults
if grep -nE 'defaults\.set\(.*warp_private_key' RelayBoxApp/Shared/Services/ProfileRepository.swift; then
    fail "ProfileRepository.swift writes warp_private_key to UserDefaults"
fi
pass "WARP private key is isolated from UserDefaults plist"

# 9. Code hygiene, zero raw Forms, unified palette & zero deprecated SwiftUI APIs
if grep -rnE '\b(NavigationView|presentationMode|navigationBarItems|autocapitalization\(|disableAutocorrection\(|Alert\()' RelayBoxApp/App/; then
    fail "Deprecated SwiftUI API found in RelayBoxApp/App/"
fi
if grep -rnE '\bForm\s*\{' RelayBoxApp/App/; then
    fail "Raw SwiftUI Form {} found in RelayBoxApp/App/ (use HiddifySectionCard)"
fi
if grep -rnE '\.(foregroundColor|cornerRadius)\(' RelayBoxApp/App/ RelayBoxWidgets/; then
    fail "Legacy .foregroundColor() or .cornerRadius() found in App/ or RelayBoxWidgets/"
fi
if grep -rnE '(Color\.(blue|green|red|orange|yellow|purple|gray)\b|\.(foregroundStyle|tint)\(\s*\.(blue|green|red|orange|yellow|purple|gray)\s*\))' RelayBoxApp/App/; then
    fail "Raw system palette color found in RelayBoxApp/App/ (use HiddifyPalette)"
fi
if grep -rnE '\.navigationBarTitleDisplayMode\(' RelayBoxApp/App/; then
    fail "Stock .navigationBarTitleDisplayMode() found in RelayBoxApp/App/ (use HiddifyPageScaffold)"
fi
if grep -rnE '\.navigationTitle\(' RelayBoxApp/App/ --exclude="ContentView.swift"; then
    fail "Stock .navigationTitle() found outside ContentView sidebar (use HiddifyPageScaffold)"
fi
if grep -rnE '\bprint\(' RelayBoxApp/ RelayBoxPacketTunnel/ RelayBoxWidgets/; then
    fail "Raw print() call found in production target"
fi
if grep -rnE '\b(try!|as!|fatalError\()' RelayBoxApp/ RelayBoxPacketTunnel/ RelayBoxWidgets/; then
    fail "Unsafe force unwrap/cast or fatalError found in production target"
fi
pass "Zero raw Forms, zero legacy modifiers/colors, zero deprecated APIs, zero print(), zero unsafe casts"

# 10. P0 compliance & security invariants
if grep -nE '<string>(dns-settings|relay|dns-proxy|app-proxy-provider|content-filter-provider|allow-vpn)</string>' RelayBoxApp/RelayBoxApp.entitlements; then
    fail "RelayBoxApp.entitlements contains unused Network Extension entries or allow-vpn"
fi
if grep -rn '"socket\.fileDescriptor"' RelayBoxPacketTunnel/; then
    fail "PacketTunnel contains disallowed KVC socket.fileDescriptor fallback"
fi
if grep -rn 'NSUbiquitousKeyValueStore' RelayBoxApp/ RelayBoxPacketTunnel/ RelayBoxWidgets/; then
    fail "NSUbiquitousKeyValueStore found in production target (app must remain 100% local-only)"
fi
if grep -q 'ubiquity-kvstore-identifier' RelayBoxApp/RelayBoxApp.entitlements; then
    fail "RelayBoxApp.entitlements must not declare ubiquity-kvstore-identifier"
fi
if grep -q 'com.apple.security.network.server' RelayBoxApp/RelayBoxApp.entitlements; then
    fail "RelayBoxApp.entitlements must not declare com.apple.security.network.server (main app opens no listening sockets)"
fi
if grep -q 'NSAllowsArbitraryLoads' RelayBoxApp/RelayBoxApp-Info.plist; then
    fail "RelayBoxApp-Info.plist must enforce ATS (remove NSAllowsArbitraryLoads)"
fi
if grep -q 'NSBonjourServices' RelayBoxApp/RelayBoxApp-Info.plist; then
    fail "RelayBoxApp-Info.plist contains unused NSBonjourServices"
fi
if grep -rnE 'URL\(string:[^)]+\)!' RelayBoxApp/ RelayBoxPacketTunnel/ RelayBoxWidgets/; then
    fail "URL(string:...)! force unwrap found in production target"
fi
if grep -n '<string>processing</string>' RelayBoxApp/RelayBoxApp-Info.plist; then
    fail "RelayBoxApp-Info.plist contains unused <string>processing</string> background mode"
fi
if grep -rn 'privacy: \.public' RelayBoxApp/ RelayBoxPacketTunnel/ RelayBoxWidgets/; then
    fail "privacy: .public log statement found in production target"
fi
if grep -rnE '\.data\(using:\s*\.utf8\)!' RelayBoxApp/ RelayBoxPacketTunnel/ RelayBoxWidgets/; then
    fail ".data(using: .utf8)! force unwrap found in production target"
fi
if grep -rnE '\bbaseAddress!' RelayBoxApp/ RelayBoxPacketTunnel/ RelayBoxWidgets/; then
    fail "baseAddress! force unwrap found in production target"
fi
if grep -nF 'URLSession(configuration: .default' RelayBoxApp/Shared/Services/SubscriptionService.swift; then
    fail "SubscriptionService.swift uses URLSession(configuration: .default (must use .ephemeral)"
fi
if grep -nF 'ForEach(NetworkUtils.getAllIPv4Addresses()' RelayBoxApp/App/ConfigOptions/HiddifyConfigOptionsView.swift; then
    fail "HiddifyConfigOptionsView.swift calls NetworkUtils.getAllIPv4Addresses() directly inside ForEach"
fi
if ! grep -qF 'protocolConfig.disconnectOnSleep = false' RelayBoxApp/Shared/VPNManager.swift; then
    fail "VPNManager.swift must explicitly set protocolConfig.disconnectOnSleep = false"
fi
if ! grep -qF 'wakeNow()' RelayBoxPacketTunnel/SingBoxTunnelEngine.swift; then
    fail "SingBoxTunnelEngine.swift must call wakeNow() for reliable iOS screen-wake recovery"
fi
strict_complete_count=$(grep -c 'SWIFT_STRICT_CONCURRENCY = complete' RelayBoxMobile.xcodeproj/project.pbxproj || true)
strict_targeted_count=$(grep -c 'SWIFT_STRICT_CONCURRENCY = targeted' RelayBoxMobile.xcodeproj/project.pbxproj || true)
if [[ "$strict_complete_count" -lt 8 ]]; then
    fail "Expected at least 8 occurrences of SWIFT_STRICT_CONCURRENCY = complete in project.pbxproj, found $strict_complete_count"
fi
if [[ "$strict_targeted_count" -ne 0 ]]; then
    fail "Expected 0 occurrences of SWIFT_STRICT_CONCURRENCY = targeted in project.pbxproj, found $strict_targeted_count"
fi
pass "Entitlements minimized, Info.plist clean, no KVC fd fallback, no cloud secret writes, zero URL/UTF-8/baseAddress force unwraps, zero privacy: .public leaks, ephemeral URLSession, cached IPv4 list, and strict concurrency (${strict_complete_count}x complete, ${strict_targeted_count}x targeted)"

# 11. Public repository privacy & secret hygiene (structural checks only)
if git ls-files -- . | grep -qi 'xcuserdata'; then
    fail "Tracked Xcode xcuserdata files found in git index"
fi
if git grep -nE '/Users/[A-Za-z0-9._-]+' -- .; then
    fail "Hardcoded local /Users/ path found in tracked files"
fi
if grep -nE 'DEVELOPMENT_TEAM[[:space:]]*=[[:space:]]*[A-Za-z0-9]+' RelayBoxMobile.xcodeproj/project.pbxproj; then
    fail "Hardcoded DEVELOPMENT_TEAM found in project.pbxproj (move to gitignored Config/LocalSigning.xcconfig)"
fi
if git grep -nE -e '-----BEGIN [A-Z ]*PRIVATE KEY-----' -- .; then
    fail "Private key block found in tracked files"
fi
if git grep -nE '(ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35})' -- .; then
    fail "Potential API/cloud/GitHub token found in tracked files"
fi
git check-ignore -q Config/LocalSigning.xcconfig || fail "Config/LocalSigning.xcconfig is NOT gitignored"
python3 - <<'PY'
import glob, os, re, sys

cjk_re = re.compile(r'[\u4e00-\u9fff]')
doc_paths = []
if os.path.isfile("README.md"):
    doc_paths.append("README.md")
for p in sorted(glob.glob("docs/**/*", recursive=True)):
    if p.startswith("docs/sessions/") or os.path.isdir(p):
        continue
    if p.endswith((".md", ".html", ".txt")):
        doc_paths.append(p)

bad = []
for p in doc_paths:
    with open(p, encoding="utf-8") as f:
        text = f.read()
    if cjk_re.search(text):
        bad.append(p)
if bad:
    print(f"Non-English CJK characters found in project docs: {bad}", file=sys.stderr)
    sys.exit(1)
PY
pass "Public repository privacy, secret hygiene & English-first documentation checks passed"

# 12. Ensure zero legacy Shadowrocket brand residue across iOS targets/project/config
if grep -rniE "shadowrocket" RelayBoxApp/ RelayBoxPacketTunnel/ RelayBoxWidgets/ RelayBoxAppTests/ Config/ RelayBoxMobile.xcodeproj/; then
    fail "Legacy Shadowrocket brand residue found inside ios/"
fi
pass "Zero legacy Shadowrocket brand residue across iOS targets, project, and config"

if [[ "$WITH_BUILD" -eq 1 ]]; then
    echo "🔨 Running iOS dual-target build..."
    xcodebuild -project RelayBoxMobile.xcodeproj -scheme RelayBoxApp -destination 'generic/platform=iOS' CODE_SIGNING_ALLOWED=NO build
    echo "🧪 Running Mac Catalyst test suite..."
    xcodebuild -project RelayBoxMobile.xcodeproj -scheme RelayBoxApp -destination 'platform=macOS,variant=Mac Catalyst' CODE_SIGNING_ALLOWED=NO IPHONEOS_DEPLOYMENT_TARGET=18.0 MACOSX_DEPLOYMENT_TARGET=15.0 test
    pass "iOS build and Mac Catalyst tests succeeded"
fi

echo "🎉 All pre-release readiness checks passed."
