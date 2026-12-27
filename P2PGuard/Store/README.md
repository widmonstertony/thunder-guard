# TonTon P2PGuard for the Mac App Store

This target shares the main app, menu bar, and filtering code. It embeds Apple's system-extension content filter. The app's sandbox does not read system logs or run `nettop`. After the user enables connection observation, the provider reports recent endpoint, process and byte-count information to the host on this Mac. The host and extension each authenticate the other's code signature, and connected clients can only see records from their own user ID. The feed is read-only; settings still go through macOS Network Extension preferences. No packet payload, URL, or connection history is written to disk or sent to an external server. The optional public IP check contacts ipify only on request.

The menu bar stays compact. Its Network tab shows current bandwidth, history for the last minute, 10 minutes, hour, 24 hours or seven days, interface totals, top observed apps, local IP, gateway, DNS and on-demand TCP connection time. The long-term history stores only aggregate rates per interface on the Mac. Its P2P Blocks tab can filter by app and shows the app, endpoint, direction, time and reason for each recent verdict. A block is counted as a BT upload or download only if the provider recognized a file piece or a file piece request. An unavailable feed is shown separately from an available feed with no recent blocks.

BT upload, BT download, and other denials each have their own ten-minute history and feed limits. Repeated direct-IP denials cannot replace BT verdicts. Use the category counters to show the corresponding records in the menu or main window.

Prepare the [offline geography resources](../README.md) under `Build/Geography/Resources` before generating the Store project. Use Xcode 27.2 and XcodeGen 2.46 or newer:

```sh
PG_STORE_TEAM=YOURTEAMID bash P2PGuard/Store/build.sh
```

This assembles an **unsigned** universal Xcode archive under `Build/P2PGuard/Store/`, and does not register identifiers, change any network filters, upload, or submit the app. For a signed archive, use `--generate-only`, open `P2PGuard/Store/TonTonP2PGuardStore.xcodeproj`, and assign the same team to both targets. The Store target identifiers are `org.thunderguard.firewall.store` and `org.thunderguard.firewall.store.filter`. Register them with the content-filter capability and provide development and distribution profiles for both. Use Apple's `content-filter-provider` entitlement in this build. The Developer ID build's `content-filter-provider-systemextension` profiles do not cover it.

The App Store upload uses Xcode's Mac App Store export and a corresponding App Store Connect app record. Before upload, use a signed test build to verify activation, app-by-app file blocking, ordinary networking, the Thunder acceptance cases, and the authenticated local feed in the sandbox. Separately verify the menu bar survives closing the window and opens it again. Do not exercise the Store provider on a production policy without deliberate activation. Apple requires final listing metadata and privacy disclosures before review.

- [System extension deployment](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)
- [Signing a macOS app for distribution](https://developer.apple.com/documentation/xcode/creating-distribution-signed-code-for-the-mac)
- [Apple's network extension entitlements](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension)

## Store feed checks

Release builds require an Apple trust anchor, the TestFlight or Mac App Store leaf marker, the exact peer signing identifier and matching team and application identifiers in signed entitlements. The TestFlight certificate OU can be `TESTFLIGHT`. Only Debug permits a development certificate with matching OU and the same identity checks. The filter also restricts each snapshot to the connecting user's UID.

Run `python3 -m unittest discover -s Tests -v` from the repository root. To check the Release requirements against two running TestFlight processes, supply the team ID, host PID and filter PID in that order.

```sh
mkdir -p Build
clang -fobjc-arc Tests/test_store_signing.m -framework Foundation -framework Security -o Build/check-store-signing
Build/check-store-signing "$TEAM_ID" "$HOST_PID" "$FILTER_PID"
```

The tool checks real signatures with Security.framework and rejects a swapped peer, wrong team or wrong application entitlement. This check alone cannot demonstrate a working XPC connection.

### Live test on a signed build

Use a test Mac with the matching host and filter active. The optional window reader needs Accessibility permission for the test runner. The Store app requires no such permission. Leave the main window on **全部 App → 拦截**, with the newest rows visible, no search, region or verdict filters, and the global BT rule off. Prepare the probe once in a new directory.

```sh
python3 Tests/live_app_acceptance.py prepare Build/StoreQA
```

Add **TonTon Peer QA.app** and allow its BT transfers. Keep the Store filter enabled. Run the first command, enable **拦截 BT 文件** for that probe only, then run the second.

```sh
python3 Tests/live_store_acceptance.py Build/StoreQA allow --build 37
python3 Tests/live_store_acceptance.py Build/StoreQA block --build 37
```

Both phases require successful HTTPS, metadata exchange and a fresh connected snapshot after all four TCP cases. The block phase requires matching probe rows for each loopback port, direction, file piece reason and time window. A missing or stale window, a wrong build or a transport failure alone cannot pass. The test does not use the direct edition's `P2PGUARD_BLOCK` logs. Separately check the menu's upload and download counters, and verify that observation can be turned off without losing block reports. Restore the test Mac's original rules afterward.

### Connection ownership and traffic regression (build 37)

Use a test account with global blocking off. Add or reselect **TonTon Peer QA.app** once to save its display name. The Store app saves only the display name and bundle ID for a watched app. Existing watched IDs without a name use the running or installed app identity when available. Removing an app from the watch list clears its saved display name.

1. Select the probe in Connections. Temporarily enable connection observation and run the allow phase with the sample. The automated block reader needs the Blocks tab, so run the connection check separately using the command below from the repository root.
2. Check the app title, sidebar, menu traffic ranking and menu block filter. When a delegated DNS connection is visible it may say **经由 mDNSResponder** in the connection detail. The owner must stay **TonTon Peer QA**. DNS caching can suppress a query. A run with no delegated flow does not verify live delegation.
3. Compare the chart's byte deltas with per-connection counts and the menu rates over the same sampling interval. Leave the app selected until the recent connections expire (about 18 seconds). Its saved title must remain stable. Disable observation and restore the previous rules.
4. Repeat the two signed-build block checks above. Verify that the selected app name and the actual process remain distinguishable in the resulting rows.

```sh
"Build/StoreQA/TonTon Peer QA.app/Contents/MacOS/TonTonPeerProbe" --https https://example.com/
```

The offline suite injects a shared DNS process, different source tokens, short-lived connections, counter resets, an interrupted feed and old snapshots without delegation data. It does not activate the extension.

### Short TCP connections and counter regressions

Observation uses system statistics and close reports. Ordinary allowed connections, including external HTTPS, get an immediate allow verdict. Observation requests no data callbacks for these connections. A user’s blocking rules still apply separately.

Supplemental byte counting is limited to TCP streams that have already passed policy checks, have matching source and process audit tokens, identify a user app explicitly set to **不拦截 BT 文件**, and have a numeric remote address that normalizes to 127.0.0.1 or ::1. The meter uses offsets and lengths only. It never reads or saves payload contents. The initial peek requests a bounded prefix of 256 KiB per direction. Each subsequent pass consumes that direction’s budget, including replayed ranges. The next peek fits inside both the remaining pass budget and the remaining absolute offset range. The meter stops at the first direction’s limit or after 128 callbacks. Invalid ranges release the stream. Beyond 2,048 active meters, additional streams use system reports alone.

On a short loopback transfer the local sender can close before the receiver gets a callback for the last fragment. For a metered connection with a positive but incomplete download count, the feed can cross-check the opposite socket’s raw system send count. Both sockets must belong to the same user, be closed, have unique reverse TCP tuples on the same loopback address, and have start and last report times within one second of each other. The sender’s positive receive count must agree with the metered upload. Corrections are limited to 256 KiB. Ambiguous pairs and uncorroborated counts are ignored. A sender’s counter alone cannot prove application-level delivery.

The feed takes the maximum per user, flow and direction across contiguous callback ranges, corroborated local peer counts, system reports and earlier observations. It never adds overlapping measurements. **回调补计 · 已观察下限** indicates a supplemental measurement. For a paired correction, the diagnostic also lists **本机对端交叉核对** and the final counters. It describes bytes seen at the filter, without claiming peer delivery. **关闭时仅报告零值** means that neither source provided any positive count. Never derive a transfer size from a window, an expected payload or a port alone.

Right-click a row and choose **查看脱敏计数**. The last three events show an ephemeral random tag, sequence, event type, raw system counts, callback counts and values before and after merging. Pairs are download / upload in bytes. A dash indicates an unavailable source. Only numbers are encoded in the diagnostic. It contains no flow UUID, user or app identity, endpoint, timestamp or payload. It shares the recent in-memory feed window and can be omitted under snapshot size pressure. Only the normal connection row shows identifying details. Share only the diagnostic text.

The app retains per-flow baselines through brief omissions. It counts a delayed first report once if the flow started during continuous observation and within the last 18 seconds. The bytes appear in the interval when reported. Initial, post-interruption and long-gap snapshots establish baselines. App chart values are bytes per sample interval. Menu app rates divide the delta by elapsed time. Interface speed uses a different source and may exclude loopback.

For a signed build, verify the running app and active extension are both 0.7.2 (37). Prepare a fresh probe with the updated fixture. Use **TonTon Peer QA → 连接** with the probe explicitly set to **不拦截 BT 文件**, global blocking off and observation temporarily on. Wait for two idle samples before starting. Start with two matched pairs. The first server waits for successful client verification before closing. The second closes immediately after its write. Both use identical bytes and the same client. Require exact counts in both cases. Stop immediately, disable observation and restore the original rule on any connectivity, log, transport or counting failure. Verify the four rows and wait for them to expire before running the six groups of 24.

```sh
python3 Tests/live_app_acceptance.py prepare Build/StoreQA37
python3 Tests/live_store_traffic.py Build/StoreQA37 --compare-close
```

1. Both TCP endpoints validate the fixed bytes. Verify the four pilot rows total 262,144 bytes down and 65,536 up. Once they expire, run the same command with `--count 24` for each group. Within 18 seconds of each group’s first transfer, compare all 24 rows at the printed loopback port. Each must show 65,536 bytes down and 16,384 bytes up (about 66 KB and 16 KB). Missing or zero-only rows fail this check even when the probe succeeds.
2. Confirm 1,572,864 bytes down and 393,216 up across the burst, allowing for display rounding. Verify the chart returns to zero after the burst without a second spike when rows expire. Hover over nonzero counters to check whether a lower report was corrected.
3. For an optional longer test after the previous rows expire, repeat with `--count 96`. Expect 6,291,456 bytes down and 1,572,864 up across all intervals. The 24-second run exceeds row retention. Compare successive samples during the run rather than expecting all rows to coexist.
4. Restore observation and the probe's original rule. The script only tests the transport and always prints `dashboard_verified: false`. The offline tests separately inject 24 report sequences including three zero closes after valid statistics, then exercise the Store provider, snapshot, client, chart totals and ranking.

### Mixed active and closed connections (build 37)

The Store provider emits JSON Booleans for `closed`. Once a flow closes, late statistics can increase its counters but cannot reopen it. The host also accepts legacy numeric 0 and 1 for this field. Missing and null flags remain valid for older snapshots. Other invalid values still fail validation.

The offline suite passes a provider snapshot containing 24 closed TCP flows, one active TCP flow and two BT verdicts through the Swift decoder and Activity model. It verifies the JSON types before decoding, the three corrected counters, traffic totals, app ranking, both verdict directions and a repeated snapshot with no extra bytes. It repeats the client check with numeric flags.

For the live regression, use the same signed-build setup as the short TCP test. Wait for prior rows to expire and select the probe in Connections with observation enabled.

```sh
python3 Tests/live_store_traffic.py Build/StoreQA37 --mixed
```

The first port handles 24 short transfers. A second port then serves four chunks over about 4.2 seconds so the active socket overlaps the 24 recent rows. During this interval, verify that the feed stays connected and the second port shows increasing counts. The block tab must still show valid counters. After the last transfer, expect 25 completed flows totaling 1,638,400 bytes down and 409,600 up. Check for missing rows, zero-only reports, duplicate spikes or a snapshot error. The command checks payloads at both ends. Verify the dashboard separately and restore the original settings.

### Build 37 short-flow acceptance

For the local QA peer only, each metered flow carries up to 32 numeric callback events in the local XPC snapshot. Each row contains sequence, direction (0 for flow, 1 for inbound, 2 for outbound), offset, length, passed bytes, next peek, reason, measured download and measured upload. The start event holds the initial peek for each direction. An out-of-range offset or length is encoded as -1. Reasons 0 through 7 indicate start, pass, half-close, invalid range, limit, system statistics, system close and late data. These diagnostics expire with the flow and are discarded first if the snapshot exceeds its size limit.

The close-burst regression models one write followed by an immediate close and two zero reports. It delivers only the data covered by the initial request. Check the real macOS callback sequence separately. Never extrapolate bytes from a requested window.

For offline checks run the command below. It skips real TCP, never loads the extension, and exercises the provider with in-memory fixtures. The tests check direct allow verdicts for ordinary traffic. For metered callbacks they verify that the current offset plus passed bytes plus the next peek fits within the byte budget, including the 1,526-byte and 231-byte cases from the incident.

```sh
env -u PG_STORE_LOOPBACK python3 -m unittest discover -s Tests -v
```

The optional local TCP fixture below is a separate step.

```sh
PG_STORE_LOOPBACK=1 python3 -m unittest discover -s Tests -v
```

The fixture creates six groups of 24 TCP transfers. It injects zero-only closes for 1, 4, 2, 2, 3 and 12 flows respectively. This mirrors the observed group counts from build 33. The original OS callback sequence is unknown. The sockets are real, while data callbacks and reports are injected into the provider in process. The tests verify every row through the Swift client and require exactly 9,437,184 bytes down and 2,359,296 up without double-counting repeated snapshots.

Before releasing, repeat six groups of 24 on a Mac running **both** signed build 37 targets with observation enabled. Include the mixed case and an overlapping paced connection. Check every short row before expiry. Exclude paced connections from the short-flow totals. Any missing row, unaccounted byte, zero-only completed transfer, stale snapshot or duplicate spike fails the run. A successful transport or injected test alone cannot pass this step.
