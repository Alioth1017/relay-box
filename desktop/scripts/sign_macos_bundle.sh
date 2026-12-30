#!/usr/bin/env bash
# Inside-out macOS signing, Hardened Runtime notarization, and DMG packaging
# for relay-box desktop bundles (bash 3.2 compatible).
#
# Usage:
#   sign_macos_bundle.sh sign-singbox <singbox_path>
#   sign_macos_bundle.sh package-app <app_path> <entitlements_path> <expected_singbox_sha256> <output_dmg_path> [output_updater_tar_gz]
#
# Environment variables:
#   SIGN_IDENTITY   Optional Developer ID Application identity (empty => ad-hoc '-')
#   KEYCHAIN_PATH   Optional keychain path passed to codesign when SIGN_IDENTITY is set
#   APPLE_ID        Optional Apple ID email for notarization
#   APPLE_PASSWORD  Optional Apple app-specific password for notarization
#   APPLE_TEAM_ID   Optional 10-character Apple Team ID for notarization

set -euo pipefail

PKG_WORK_DIR=""

sha256_file() {
  shasum -a 256 "$1" | awk '{print tolower($1)}'
}

is_macho() {
  local desc
  desc="$(file -b "$1" 2>/dev/null || true)"
  case "${desc}" in
    *Mach-O*) return 0 ;;
    *) return 1 ;;
  esac
}

is_macho_executable() {
  local desc
  desc="$(file -b "$1" 2>/dev/null || true)"
  case "${desc}" in
    *Mach-O*executable*) return 0 ;;
    *) return 1 ;;
  esac
}

is_macho_library() {
  local f="$1"
  local desc
  case "${f}" in
    *.dylib|*.so) return 0 ;;
  esac
  desc="$(file -b "${f}" 2>/dev/null || true)"
  case "${desc}" in
    *Mach-O*"dynamically linked shared library"*|*Mach-O*bundle*) return 0 ;;
    *) return 1 ;;
  esac
}

sign_item() {
  local target="$1"
  local use_entitlements="$2"
  local ent_path="${3:-}"
  local args=(--force)

  if [ -n "${SIGN_IDENTITY:-}" ]; then
    args+=(--options runtime --timestamp)
    if [ -n "${KEYCHAIN_PATH:-}" ]; then
      args+=(--keychain "${KEYCHAIN_PATH}")
    fi
    if [ "${use_entitlements}" -eq 1 ] && [ -n "${ent_path}" ]; then
      args+=(--entitlements "${ent_path}")
    fi
    args+=(--sign "${SIGN_IDENTITY}")
  else
    args+=(--sign -)
  fi

  codesign "${args[@]}" "${target}"
}

notarize_and_wait() {
  local artifact="$1"
  local json_out="$2"
  local rc=0

  echo "Submitting for Apple notarization: ${artifact}"
  set +e
  xcrun notarytool submit "${artifact}" \
    --apple-id "${APPLE_ID}" \
    --password "${APPLE_PASSWORD}" \
    --team-id "${APPLE_TEAM_ID}" \
    --wait \
    --output-format json > "${json_out}"
  rc=$?
  set -e

  cat "${json_out}"
  local parsed status sub_id
  parsed="$(python3 - "${json_out}" <<'PY'
import json, sys
from pathlib import Path
raw = Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace").strip()
if not raw:
    print("UNKNOWN\t")
else:
    data = json.loads(raw)
    print(f"{data.get('status', 'UNKNOWN')}\t{data.get('id', '')}")
PY
  )"
  status="$(printf '%s' "${parsed}" | cut -f1)"
  sub_id="$(printf '%s' "${parsed}" | cut -f2)"

  if [ "${rc}" -ne 0 ] || [ "${status}" != "Accepted" ]; then
    echo "ERROR: notarization failed (rc=${rc}, status=${status}, id=${sub_id})" >&2
    if [ -n "${sub_id}" ]; then
      echo "=== Apple notarization log (${sub_id}) ===" >&2
      xcrun notarytool log "${sub_id}" \
        --apple-id "${APPLE_ID}" \
        --password "${APPLE_PASSWORD}" \
        --team-id "${APPLE_TEAM_ID}" >&2 || true
    fi
    exit 1
  fi
  echo "Notarization accepted (${sub_id})"
}

cmd_sign_singbox() {
  local sb_path="$1"
  if [ ! -f "${sb_path}" ]; then
    echo "ERROR: sing-box binary not found: ${sb_path}" >&2
    exit 1
  fi
  if [ -n "${SIGN_IDENTITY:-}" ]; then
    echo "Signing sing-box with Developer ID Hardened Runtime: ${sb_path}"
  else
    echo "Signing sing-box ad-hoc: ${sb_path}"
  fi
  sign_item "${sb_path}" 0
  codesign --verify --strict --verbose=2 "${sb_path}"
}

cmd_package_app() {
  local app_path="$1"
  local ent_path="$2"
  local expected_sb_sha="$3"
  local out_dmg="$4"
  local out_tar="${5:-}"

  expected_sb_sha="$(printf '%s' "${expected_sb_sha}" | tr '[:upper:]' '[:lower:]')"
  if [ ! -d "${app_path}" ]; then
    echo "ERROR: app bundle not found: ${app_path}" >&2
    exit 1
  fi
  if [ ! -f "${ent_path}" ]; then
    echo "ERROR: entitlements plist not found: ${ent_path}" >&2
    exit 1
  fi
  if [[ ! "${expected_sb_sha}" =~ ^[0-9a-f]{64}$ ]]; then
    echo "ERROR: invalid expected sing-box sha256: '${expected_sb_sha}'" >&2
    exit 1
  fi

  local sb_in_app="${app_path}/Contents/MacOS/sing-box"
  if [ ! -f "${sb_in_app}" ]; then
    echo "ERROR: sing-box missing inside app bundle: ${sb_in_app}" >&2
    exit 1
  fi

  local actual_sb_sha
  actual_sb_sha="$(sha256_file "${sb_in_app}")"
  if [ "${actual_sb_sha}" != "${expected_sb_sha}" ]; then
    echo "ERROR: pre-sign sing-box SHA-256 mismatch (got ${actual_sb_sha}, expected ${expected_sb_sha})" >&2
    exit 1
  fi

  local notarize_enabled=0
  if [ -n "${SIGN_IDENTITY:-}" ] && [ -n "${APPLE_ID:-}" ] && [ -n "${APPLE_PASSWORD:-}" ] && [ -n "${APPLE_TEAM_ID:-}" ]; then
    notarize_enabled=1
  fi

  local mode_label="ad-hoc"
  if [ -n "${SIGN_IDENTITY:-}" ]; then
    if [ "${notarize_enabled}" -eq 1 ]; then
      mode_label="Developer ID + Notarize"
    else
      mode_label="Developer ID"
    fi
  fi
  echo "Packaging ${app_path} (${mode_label})"

  # Pass 1: Sign shared libraries (.dylib/.so/bundles) in Frameworks and Resources
  local root f
  local lib_count=0
  for root in "${app_path}/Contents/Frameworks" "${app_path}/Contents/Resources"; do
    [ -d "${root}" ] || continue
    while IFS= read -r -d '' f; do
      if is_macho "${f}" && is_macho_library "${f}"; then
        sign_item "${f}" 0
        lib_count=$((lib_count + 1))
      fi
    done < <(find "${root}" -type f -print0)
  done
  echo "Signed ${lib_count} nested shared libraries"

  # Pass 2: Sign Mach-O executables under Contents/Resources (e.g., python3*) with entitlements
  local res_exec_count=0
  if [ -d "${app_path}/Contents/Resources" ]; then
    while IFS= read -r -d '' f; do
      if is_macho "${f}" && is_macho_executable "${f}"; then
        sign_item "${f}" 1 "${ent_path}"
        res_exec_count=$((res_exec_count + 1))
      fi
    done < <(find "${app_path}/Contents/Resources" -type f -print0)
  fi
  echo "Signed ${res_exec_count} nested resource executables"

  # Pass 3: Sign Contents/MacOS/* (SKIP sing-box to keep RELAY_PINNED_SINGBOX_SHA256 exact!)
  local base
  while IFS= read -r -d '' f; do
    base="$(basename "${f}")"
    if [ "${base}" = "sing-box" ]; then
      echo "Skipping Contents/MacOS/sing-box (already signed before SHA-256 pinning)"
      continue
    elif [ "${base}" = "relay-box-helper" ]; then
      echo "Signing Contents/MacOS/relay-box-helper (strict Hardened Runtime)"
      sign_item "${f}" 0
    elif is_macho "${f}"; then
      echo "Signing Contents/MacOS/${base} (with entitlements)"
      sign_item "${f}" 1 "${ent_path}"
    fi
  done < <(find "${app_path}/Contents/MacOS" -maxdepth 1 -type f -print0)

  # Pass 4: Sign outer .app bundle (NEVER use --deep so sing-box stays untouched)
  sign_item "${app_path}" 1 "${ent_path}"

  # Verify signature and confirm sing-box SHA-256 is unchanged
  codesign --verify --deep --strict --verbose=2 "${app_path}"
  actual_sb_sha="$(sha256_file "${sb_in_app}")"
  if [ "${actual_sb_sha}" != "${expected_sb_sha}" ]; then
    echo "ERROR: post-sign sing-box SHA-256 changed! (got ${actual_sb_sha}, expected ${expected_sb_sha})" >&2
    exit 1
  fi
  echo "Verified sing-box SHA-256 unchanged after signing: ${actual_sb_sha}"

  PKG_WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/relay-box-macos-pkg.XXXXXX")"
  cleanup_pkg() {
    if [ -n "${PKG_WORK_DIR:-}" ]; then
      rm -rf "${PKG_WORK_DIR}"
    fi
  }
  trap cleanup_pkg EXIT

  # Notarize and staple .app
  if [ "${notarize_enabled}" -eq 1 ]; then
    local app_zip="${PKG_WORK_DIR}/$(basename "${app_path}").zip"
    ditto -c -k --keepParent "${app_path}" "${app_zip}"
    notarize_and_wait "${app_zip}" "${PKG_WORK_DIR}/notary-app.json"
    xcrun stapler staple "${app_path}"
    xcrun stapler validate "${app_path}"
    spctl --assess --type execute -vvv "${app_path}"
  fi

  # Optional updater tarball
  if [ -n "${out_tar}" ]; then
    mkdir -p "$(dirname "${out_tar}")"
    COPYFILE_DISABLE=1 tar -czf "${out_tar}" -C "$(dirname "${app_path}")" "$(basename "${app_path}")"
    echo "Created updater archive: ${out_tar}"
  fi

  # Create .dmg preserving signatures and symlinks (retry for CI hdiutil flakiness)
  local dmg_stage="${PKG_WORK_DIR}/dmg-stage"
  mkdir -p "${dmg_stage}" "$(dirname "${out_dmg}")"
  ditto "${app_path}" "${dmg_stage}/$(basename "${app_path}")"
  ln -s /Applications "${dmg_stage}/Applications"

  local attempt=1
  local dmg_ok=0
  while [ "${attempt}" -le 3 ]; do
    rm -f "${out_dmg}"
    if hdiutil create -volname "RelayBox" -srcfolder "${dmg_stage}" -ov -format UDZO "${out_dmg}"; then
      dmg_ok=1
      break
    fi
    echo "hdiutil create failed (attempt ${attempt}/3); retrying in 5s..." >&2
    attempt=$((attempt + 1))
    sleep 5
  done
  if [ "${dmg_ok}" -ne 1 ]; then
    echo "ERROR: hdiutil create failed after 3 attempts" >&2
    exit 1
  fi

  # Sign, notarize, and staple .dmg
  if [ -n "${SIGN_IDENTITY:-}" ]; then
    local dmg_sign_args=(--force --timestamp)
    if [ -n "${KEYCHAIN_PATH:-}" ]; then
      dmg_sign_args+=(--keychain "${KEYCHAIN_PATH}")
    fi
    dmg_sign_args+=(--sign "${SIGN_IDENTITY}" "${out_dmg}")
    codesign "${dmg_sign_args[@]}"
    codesign --verify --strict --verbose=2 "${out_dmg}"
  fi

  if [ "${notarize_enabled}" -eq 1 ]; then
    notarize_and_wait "${out_dmg}" "${PKG_WORK_DIR}/notary-dmg.json"
    xcrun stapler staple "${out_dmg}"
    xcrun stapler validate "${out_dmg}"
  fi

  echo "Packaged DMG successfully: ${out_dmg}"
}

main() {
  if [ "$#" -lt 1 ]; then
    echo "Usage: $0 <sign-singbox|package-app> ..." >&2
    exit 1
  fi
  local subcmd="$1"
  shift
  case "${subcmd}" in
    sign-singbox)
      if [ "$#" -ne 1 ]; then
        echo "Usage: $0 sign-singbox <singbox_path>" >&2
        exit 1
      fi
      cmd_sign_singbox "$1"
      ;;
    package-app)
      if [ "$#" -lt 4 ] || [ "$#" -gt 5 ]; then
        echo "Usage: $0 package-app <app_path> <entitlements_path> <expected_singbox_sha256> <output_dmg_path> [output_updater_tar_gz]" >&2
        exit 1
      fi
      cmd_package_app "$1" "$2" "$3" "$4" "${5:-}"
      ;;
    *)
      echo "ERROR: unknown subcommand: ${subcmd}" >&2
      exit 1
      ;;
  esac
}

main "$@"
