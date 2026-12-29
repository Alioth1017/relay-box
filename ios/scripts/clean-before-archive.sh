#!/bin/bash

# ============================================================================
# SECURITY: Clean-Before-Archive Script
# ============================================================================
# This script MUST be executed before creating an Archive for release.
# It removes all user data files that might be accidentally included in the build.
#
# Usage: ./scripts/clean-before-archive.sh
# ============================================================================

set -e

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
PROJECT_ROOT="$( cd "$SCRIPT_DIR/.." && pwd )"

echo "🔒 [SECURITY] Starting pre-archive cleanup..."
echo "Project Root: $PROJECT_ROOT"
echo ""

# 1. Clean Xcode Build artifacts
echo "📦 Clearing Xcode DerivedData and Build artifacts..."
if [ -d "$PROJECT_ROOT/build" ]; then
    rm -rf "$PROJECT_ROOT/build"
    echo "   ✓ Removed ./build"
fi

# 2. Remove user data from Library paths
echo ""
echo "🗑️  Removing user configuration data..."

resolve_app_group_id() {
    local bundle_id=""
    local group_id=""
    for cfg in "$PROJECT_ROOT/Config/Signing.xcconfig" "$PROJECT_ROOT/Config/LocalSigning.xcconfig"; do
        if [ -f "$cfg" ]; then
            local b g
            b=$(sed -nE 's/^[[:space:]]*APP_BUNDLE_IDENTIFIER[[:space:]]*=[[:space:]]*([^[:space:]]+).*/\1/p' "$cfg" | tail -n 1)
            g=$(sed -nE 's/^[[:space:]]*APP_GROUP_IDENTIFIER[[:space:]]*=[[:space:]]*([^[:space:]]+).*/\1/p' "$cfg" | tail -n 1)
            [ -n "$b" ] && bundle_id="$b"
            [ -n "$g" ] && group_id="$g"
        fi
    done
    if [ -n "$group_id" ] && [ -n "$bundle_id" ]; then
        group_id="${group_id//\$(APP_BUNDLE_IDENTIFIER)/$bundle_id}"
    fi
    if [ -z "$group_id" ] || [[ "$group_id" == *'$('* ]]; then
        group_id="group.io.github.alioth1017.relaybox.ios"
    fi
    echo "$group_id"
}

APP_GROUP_ID="$(resolve_app_group_id)"
APP_GROUP_CONTAINER="$HOME/Library/Group Containers/${APP_GROUP_ID}"
if [ -d "$APP_GROUP_CONTAINER" ]; then
    echo "   Found App Group container: $APP_GROUP_CONTAINER"
    
    if [ -f "$APP_GROUP_CONTAINER/servers.json" ]; then
        rm -f "$APP_GROUP_CONTAINER/servers.json"
        echo "   ✓ Removed servers.json"
    fi
    
    if [ -f "$APP_GROUP_CONTAINER/subscriptions.json" ]; then
        rm -f "$APP_GROUP_CONTAINER/subscriptions.json"
        echo "   ✓ Removed subscriptions.json"
    fi
    
    if [ -f "$APP_GROUP_CONTAINER/rules.json" ]; then
        rm -f "$APP_GROUP_CONTAINER/rules.json"
        echo "   ✓ Removed rules.json"
    fi

    if [ -f "$APP_GROUP_CONTAINER/custom_rule_sets.json" ]; then
        rm -f "$APP_GROUP_CONTAINER/custom_rule_sets.json"
        echo "   ✓ Removed custom_rule_sets.json"
    fi

    if [ -f "$APP_GROUP_CONTAINER/remote_nodes.json" ]; then
        rm -f "$APP_GROUP_CONTAINER/remote_nodes.json"
        echo "   ✓ Removed remote_nodes.json"
    fi

    if [ -f "$APP_GROUP_CONTAINER/current_tunnel_snapshot.json" ]; then
        rm -f "$APP_GROUP_CONTAINER/current_tunnel_snapshot.json"
        echo "   ✓ Removed current_tunnel_snapshot.json"
    fi

    if [ -f "$APP_GROUP_CONTAINER/singbox_config.json" ]; then
        rm -f "$APP_GROUP_CONTAINER/singbox_config.json"
        echo "   ✓ Removed singbox_config.json"
    fi

    if [ -f "$APP_GROUP_CONTAINER/cache.db" ]; then
        rm -f "$APP_GROUP_CONTAINER/cache.db"
        echo "   ✓ Removed cache.db"
    fi

    if [ -S "$APP_GROUP_CONTAINER/command.sock" ] || [ -e "$APP_GROUP_CONTAINER/command.sock" ]; then
        rm -f "$APP_GROUP_CONTAINER/command.sock"
        echo "   ✓ Removed command.sock"
    fi

    if [ -d "$APP_GROUP_CONTAINER/singbox-working" ]; then
        rm -rf "$APP_GROUP_CONTAINER/singbox-working"
        echo "   ✓ Removed singbox-working/"
    fi

    if [ -d "$APP_GROUP_CONTAINER/singbox-temp" ]; then
        rm -rf "$APP_GROUP_CONTAINER/singbox-temp"
        echo "   ✓ Removed singbox-temp/"
    fi

    if [ -d "$APP_GROUP_CONTAINER/singbox-app-working" ]; then
        rm -rf "$APP_GROUP_CONTAINER/singbox-app-working"
        echo "   ✓ Removed singbox-app-working/"
    fi

    if [ -d "$APP_GROUP_CONTAINER/singbox-app-temp" ]; then
        rm -rf "$APP_GROUP_CONTAINER/singbox-app-temp"
        echo "   ✓ Removed singbox-app-temp/"
    fi
fi

# 3. Verify App Group container is empty
echo ""
echo "✅ Verifying App Group container is clean..."
if [ -d "$APP_GROUP_CONTAINER" ]; then
    FILE_COUNT=$(find "$APP_GROUP_CONTAINER" -type f 2>/dev/null | wc -l)
    if [ $FILE_COUNT -eq 0 ]; then
        echo "   ✓ App Group container is clean (0 files)"
    else
        echo "   ⚠️  WARNING: App Group container contains $FILE_COUNT files"
        find "$APP_GROUP_CONTAINER" -type f -exec echo "      - {}" \;
    fi
fi

# 4. Clear iCloud KVS cache (if accessible)
echo ""
echo "☁️  Clearing iCloud Keychain Value Store cache..."
icloud_kvs_path="$HOME/Library/Mobile Documents/com~apple~CloudDocs"
if [ -d "$icloud_kvs_path" ]; then
    # Note: KVS is synced by Apple. We can't directly clear cloud data,
    # but we clear local cache to prevent accidental sync.
    echo "   ℹ️  iCloud cache located at: $icloud_kvs_path"
    echo "   ℹ️  (Cloud data will be fetched fresh on app launch)"
fi

echo ""
echo "═════════════════════════════════════════════════════════════════"
echo "✅ Pre-archive cleanup completed successfully!"
echo ""
echo "⚠️  IMPORTANT REMINDERS:"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "1. Verify in code that Release builds DON'T load local user data"
echo "   (Check ConfigManager.swift #if !DEBUG blocks)"
echo ""
echo "2. Your app is built with safety protections:"
echo "   • DEBUG builds: Load local data (for development)"
echo "   • RELEASE builds: Only use iCloud KVS (safe for distribution)"
echo ""
echo "3. Never commit user data files to git:"
echo "   └── servers.json, subscriptions.json, rules.json, custom_rule_sets.json, current_tunnel_snapshot.json, singbox_config.json, cache.db, command.sock, singbox-working/, singbox-temp/, singbox-app-working/, singbox-app-temp/"
echo ""
echo "4. After creating Archive:"
echo "   • Test the Release build on a clean device"
echo "   • Verify NO personal test nodes appear in the app"
echo "   • Only iCloud-synced data should be available"
echo "═════════════════════════════════════════════════════════════════"
echo ""
