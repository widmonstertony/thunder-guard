#!/bin/bash
# Package the app and its two embedded extensions for an existing local installer.
# This only declares the project's public capabilities. iPadOS decides availability.
set -euo pipefail
cd "$(dirname "$0")"
base="$PWD/../../Build/P2PGuard/Local-37/iPad"
dest=$(mktemp -d "$base/GuardLocal.XXXXXX")
app="$dest/Payload/GuardSystem.app"
mkdir -p "$dest/Payload"
identity=-
entitlements="$PWD/Guard.entitlements"
if [[ "${1:-}" == --development || "${1:-}" == --local-debug ]]; then
    # Apple's NEFilterManager development test mode for our own debug build only.
    if [[ "$1" == --development ]]; then identity="Apple Development"; fi
    entitlements="$dest/Debug.entitlements"
    cp Guard.entitlements "$entitlements"
    plutil -insert get-task-allow -bool YES "$entitlements"
    ditto "$base/LocalDebug/Build/Products/Debug-iphoneos/GuardSystem.app" "$app"
    for lib in "$app"/*.dylib "$app"/PlugIns/*.appex/*.dylib; do
        [[ -f "$lib" ]] && codesign --sign "$identity" --timestamp=none "$lib"
    done
else
    ditto "$base/System/Build/Products/Release-iphoneos/GuardSystem.app" "$app"
fi
for part in "$app"/PlugIns/*.appex "$app";do
    codesign --sign "$identity" --entitlements "$entitlements" --generate-entitlement-der --timestamp=none "$part"
    codesign --verify --strict "$part"
    plutil -extract CFBundleIdentifier raw "$part/Info.plist"
    plutil -extract CFBundleVersion raw "$part/Info.plist"
done
codesign --verify --deep --strict "$app"
ditto -c -k --keepParent "$dest/Payload" "$dest/GuardSystem-local.ipa"
unzip -tq "$dest/GuardSystem-local.ipa"
mv "$dest/GuardSystem-local.ipa" "$base/GuardSystem-local.ipa"
