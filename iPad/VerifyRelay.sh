#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
out="$PWD/../Build/P2PGuard/Local-37/iPad"
mkdir -p "$out"
xcrun clang -Wall -Wextra -Werror -I../P2PGuard/Filter TestRelay.c ../P2PGuard/Filter/PeerClassifier.c -o "$out/TestRelay"
"$out/TestRelay"
xcrun clang -Wall -Wextra -Werror -I../P2PGuard/Filter ../Tests/test_p2p_classifier.c ../P2PGuard/Filter/PeerClassifier.c -o "$out/TestClassifier"
"$out/TestClassifier"
python3 TestDisplay.py
xcrun clang -fobjc-arc -Wall -Werror -framework Foundation -I../P2PGuard/Filter SystemFilter/TestInspect.m ../P2PGuard/Filter/PeerClassifier.c -o "$out/TestInspect"
"$out/TestInspect"
xcrun clang -Wall -Wextra -Werror -fobjc-arc -framework Foundation -I../P2PGuard/Filter Direct/TestRouting.m Direct/Route.m ../P2PGuard/Filter/PeerClassifier.c -o "$out/TestRouting"
"$out/TestRouting"
xcrun clang -Wall -Wextra -Werror -fobjc-arc -framework Foundation -I../P2PGuard/Filter SystemFilter/TestFlows.m Direct/Route.m ../P2PGuard/Filter/PeerClassifier.c -o "$out/TestFlows"
"$out/TestFlows"
xcrun clang -Wall -Wextra -Werror -fobjc-arc -framework Foundation -I../P2PGuard/Filter SystemFilter/TestUTP.m Direct/Route.m ../P2PGuard/Filter/PeerClassifier.c -o "$out/TestUTP"
"$out/TestUTP"
if [[ -f SystemFilter/Generated/ip4ranges.bin && -f SystemFilter/Generated/ip6ranges.bin ]]; then
    xcrun clang -Wall -Werror -fobjc-arc -framework Foundation SystemFilter/TestRegion.m -o "$out/TestRegion"
    "$out/TestRegion"
fi
xcrun swiftc -module-cache-path "$out/SwiftModuleCache" SystemFilter/ReportStatus.swift SystemFilter/TestReportStatus.swift -o "$out/TestReportStatus"
"$out/TestReportStatus"
xcrun swiftc -module-cache-path "$out/SwiftModuleCache" SystemFilter/SelectionRequest.swift SystemFilter/TestSelectionRequest.swift -o "$out/TestSelectionRequest"
"$out/TestSelectionRequest"
