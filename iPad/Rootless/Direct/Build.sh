#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
out="$PWD/../Build/P2PGuard/Local-37/iPad/Direct24"
mkdir -p "$out"
flags=PG_ROOTLESS
if [[ ${1:-} == --qa ]];then flags+=" PG_DIRECT_QA";fi
bash Rootless/Direct/ServiceBuild.sh "$@"
cd SystemFilter
python3 Prepare.py
sed -e 's/name: GuardSystem/name: GuardDirect/' -e '/CODE_SIGN_ENTITLEMENTS:/d' -e 's/CURRENT_PROJECT_VERSION: 23/CURRENT_PROJECT_VERSION: 24/' -e '/- target: GuardData/,$d' project.yml >Direct.generated.yml
xcodegen generate --spec Direct.generated.yml
xcodebuild -project GuardDirect.xcodeproj -scheme GuardSystem -configuration Release -destination generic/platform=iOS -derivedDataPath "$out/ui" CODE_SIGNING_ALLOWED=NO "SWIFT_ACTIVE_COMPILATION_CONDITIONS=$flags" DEPLOYMENT_POSTPROCESSING=YES STRIP_INSTALLED_PRODUCT=YES COPY_PHASE_STRIP=YES build > "$out/ui.log" 2>&1 || {
    grep -E "error:|warning:|BUILD FAILED" "$out/ui.log" | tail -12;exit 1
}
app="$out/ui/Build/Products/Release-iphoneos/GuardSystem.app"
codesign -f -s - "$app"
codesign --verify --deep --strict "$app"
plutil -extract CFBundleVersion raw "$app/Info.plist"
