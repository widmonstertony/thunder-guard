#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
out="$PWD/../Build/P2PGuard/Local-37/iPad/Direct24"
mkdir -p "$out"
extra=()
if [[ ${1:-} == --qa ]];then extra+=(-DPG_DIRECT_QA);fi
xcrun --sdk iphoneos clang -target arm64-apple-ios16.1 -Wall -Wextra -Werror -Os -fobjc-arc -framework Foundation -I../P2PGuard/Filter ${extra[@]+"${extra[@]}"} Rootless/Direct/Firewall.m Direct/Route.m ../P2PGuard/Filter/PeerClassifier.c -o "$out/guard"
codesign -f -s - --identifier org.thunderguard.ipad.direct "$out/guard"
codesign --verify --strict "$out/guard"
