#!/bin/bash
# Make a single device-specific development build. Does not install or enable.
set -euo pipefail
cd "$(dirname "$0")"
export DEVELOPMENT_TEAM="${DEVELOPMENT_TEAM:?Set the development team}"
export PG_DEVICE="${PG_DEVICE:?Select the paired testing device}"
dest="$PWD/../../Build/P2PGuard/Local-37/iPad/Development"
mkdir -p "$dest"
python3 Prepare.py
xcodegen generate --spec project.yml
options=()
if [[ "${1:-}" == --update-profiles ]]; then options+=(-allowProvisioningUpdates); fi
xcodebuild -project GuardSystem.xcodeproj -scheme GuardSystem -configuration Debug \
    -destination generic/platform=iOS -derivedDataPath "$dest" DEVELOPMENT_TEAM="$DEVELOPMENT_TEAM" \
    ${options[@]+"${options[@]}"} build >"$dest/build.log" 2>&1 || {
    grep -E 'error:|BUILD FAILED' "$dest/build.log" | tail -12
    exit 1
}
app="$dest/Build/Products/Debug-iphoneos/GuardSystem.app"
python3 CheckSigning.py "$app"
echo "Development build verified. No device settings changed."
