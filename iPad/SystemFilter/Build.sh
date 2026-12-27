#!/bin/bash
set -eu
cd "$(dirname "$0")"
dest="$PWD/../../Build/P2PGuard/Local-37/iPad/System"
mkdir -p "$dest"
python3 Prepare.py
xcodegen generate --spec project.yml
xcodebuild -project GuardSystem.xcodeproj -scheme GuardSystem -configuration Release -destination generic/platform=iOS -derivedDataPath "$dest" CODE_SIGNING_ALLOWED=NO build >"$dest/build.log" 2>&1 || {
 grep -E "error:|warning:|BUILD FAILED" "$dest/build.log" | tail -15
 exit 1
}
grep -E "warning:|BUILD SUCCEEDED" "$dest/build.log" | tail -12
