#!/bin/bash

set -euo pipefail

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
PROJECT_ROOT="$( cd "$SCRIPT_DIR/.." && pwd )"
REPO_ROOT="$( cd "$PROJECT_ROOT/.." && pwd )"

if [ -z "${SING_BOX_VERSION:-}" ]; then
    LOCK_FILE="${REPO_ROOT}/sing-box.lock.json"
    if [ ! -f "${LOCK_FILE}" ]; then
        echo "ERROR: Missing ${LOCK_FILE} and SING_BOX_VERSION is unset" >&2
        exit 1
    fi
    LOCK_VER="$(python3 - "${LOCK_FILE}" <<'PY'
import json, re, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
ver = data.get("version")
if not isinstance(ver, str) or not re.match(r"^\d+\.\d+\.\d+$", ver):
    raise SystemExit(f"Invalid version in {sys.argv[1]}: {ver!r}")
print(f"v{ver}")
PY
)"
    SING_BOX_VERSION="${LOCK_VER}"
fi
GOMOBILE_VERSION="v0.1.13"
LIBBOX_PLATFORMS="${LIBBOX_PLATFORMS:-ios/arm64,iossimulator/arm64,maccatalyst/arm64}"

GOPATH_BIN="$(go env GOPATH)/bin"
export PATH="${GOPATH_BIN}:${PATH}"

echo "Building Libbox.xcframework"
echo "  sing-box version : ${SING_BOX_VERSION}"
echo "  gomobile version : ${GOMOBILE_VERSION}"
echo "  platforms        : ${LIBBOX_PLATFORMS}"

if ! command -v gomobile >/dev/null 2>&1 || ! command -v gobind >/dev/null 2>&1; then
    echo "Installing gomobile/gobind ${GOMOBILE_VERSION}..."
    go install -v "github.com/sagernet/gomobile/cmd/gomobile@${GOMOBILE_VERSION}"
    go install -v "github.com/sagernet/gomobile/cmd/gobind@${GOMOBILE_VERSION}"
fi

CACHE_DIR="${XDG_CACHE_HOME:-$HOME/Library/Caches}/relaybox/sing-box-${SING_BOX_VERSION}"
if [ -d "${CACHE_DIR}" ] && [ ! -f "${CACHE_DIR}/go.mod" ]; then
    rm -rf "${CACHE_DIR}"
fi

if [ ! -d "${CACHE_DIR}" ]; then
    echo "Fetching SagerNet/sing-box (${SING_BOX_VERSION}) into ${CACHE_DIR}..."
    if ! git clone --depth 1 --branch "${SING_BOX_VERSION}" https://github.com/SagerNet/sing-box.git "${CACHE_DIR}"; then
        echo "git clone failed, falling back to GitHub API tarball..."
        rm -rf "${CACHE_DIR}"
        TARBALL="${CACHE_DIR}.tar.gz"
        curl -fSL --retry 3 --connect-timeout 15 --max-time 300 \
            -H "Accept: application/vnd.github+json" \
            -o "${TARBALL}" \
            "https://api.github.com/repos/SagerNet/sing-box/tarball/${SING_BOX_VERSION}"
        mkdir -p "${CACHE_DIR}"
        tar -xzf "${TARBALL}" -C "${CACHE_DIR}" --strip-components=1
        rm -f "${TARBALL}"
    fi
fi

# Upstream sing-box (1.14.x+) guards UIKit in service/powerreport/device_darwin.m
# with `#if TARGET_OS_IOS`, which fails under gomobile maccatalyst because
# TARGET_OS_IOS is 1 on Mac Catalyst while iOSSupport headers are not on clang's default path.
POWERREPORT_OBJC="${CACHE_DIR}/service/powerreport/device_darwin.m"
if [ -f "${POWERREPORT_OBJC}" ] && ! grep -q "TARGET_OS_MACCATALYST" "${POWERREPORT_OBJC}"; then
    echo "Patching service/powerreport/device_darwin.m for Mac Catalyst..."
    python3 -c '
p = "'"${POWERREPORT_OBJC}"'"
with open(p, "r") as f:
    s = f.read()
s = s.replace("#if TARGET_OS_IOS\n", "#if TARGET_OS_IOS && !TARGET_OS_MACCATALYST\n")
with open(p, "w") as f:
    f.write(s)
'
fi

LIBBOX_VERSION="${SING_BOX_VERSION#v}"
LIBBOX_TAGS="with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api,with_dhcp,grpcnotrace,http2legacy,badlinkname,tfogo_checklinkname0"
LIBBOX_LDFLAGS="-X github.com/sagernet/sing-box/constant.Version=${LIBBOX_VERSION} -X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -checklinkname=0 -s -w -buildid="

echo "Running gomobile bind (${LIBBOX_VERSION}, lean iOS tags)..."
(
    cd "${CACHE_DIR}"
    rm -rf Libbox.xcframework
    gomobile bind -v \
        -target "${LIBBOX_PLATFORMS}" \
        -libname=box \
        -tags-not-macos=with_low_memory \
        -iosversion=15.0 \
        -macosversion=13.0 \
        -tvosversion=17.0 \
        -trimpath \
        -buildvcs=false \
        -ldflags "${LIBBOX_LDFLAGS}" \
        -tags "${LIBBOX_TAGS}" \
        ./experimental/libbox
)

BUILT_FRAMEWORK="${CACHE_DIR}/Libbox.xcframework"
if [ ! -d "${BUILT_FRAMEWORK}" ]; then
    echo "ERROR: Expected framework not found at ${BUILT_FRAMEWORK}" >&2
    exit 1
fi

OUTPUT_DIR="${PROJECT_ROOT}/Frameworks"
STAGE_FRAMEWORK="${OUTPUT_DIR}/.Libbox.xcframework.tmp.$$"
DEST_FRAMEWORK="${OUTPUT_DIR}/Libbox.xcframework"

mkdir -p "${OUTPUT_DIR}"
rm -rf "${STAGE_FRAMEWORK}"
cp -R "${BUILT_FRAMEWORK}" "${STAGE_FRAMEWORK}"
rm -rf "${DEST_FRAMEWORK}"
mv "${STAGE_FRAMEWORK}" "${DEST_FRAMEWORK}"

echo "Verifying XCFramework slices..."
plutil -p "${DEST_FRAMEWORK}/Info.plist"
echo "Binary type check:"
file "${DEST_FRAMEWORK}/ios-arm64/Libbox.framework/Libbox" || true
echo "Done: ${DEST_FRAMEWORK}"
