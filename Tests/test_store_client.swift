import Foundation

@main
struct StoreClientTests {
    static func failure(_ result: Result<StoreFeed, StoreFeedError>) -> StoreFeedError {
        guard case let .failure(error) = result else { fatalError("unexpected success") }
        return error
    }

    @MainActor static func main() async throws {
        if CommandLine.arguments.contains("--meter") {
            let feed = try StoreFeed.decode(FileHandle.standardInput.readDataToEndOfFile()).get()
            let start = feed.flows.compactMap(\.startedAt).min()!
            let client = Activity()
            client.applyStoreFeed(.success(StoreFeed(flows: [], blocks: [], sampledAt: start - 1)))
            client.applyStoreFeed(.success(feed))
            let rows = client.processes.flatMap(\.connections)
            assert(rows.count == 144 && Set(rows.map(\.id)).count == 144)
            assert(rows.allSatisfy { $0.closed && !$0.zeroClose && $0.received == 65536 && $0.sent == 16384 })
            assert(rows.filter(\.supplemented).count == 24)
            for flow in feed.flows {
                guard let events = flow.callbackTrace, let last = events.last else { fatalError("missing callbacks") }
                assert(events.count <= 32 && events.allSatisfy { $0.count == 9 })
                assert(last[6] == 6 && last[7] == 65536 && last[8] == 16384)
            }
            for row in rows {
                let detail = row.countDiagnostic!
                assert(detail.contains("65536 / 16384") && !detail.contains(row.path))
                assert(!detail.contains("127.0.0.1") && !detail.contains("mDNSResponder") && !detail.contains("peer-app"))
            }
            let key = "app:org.thunderguard.qa.peer-app"
            let total = Traffic(down: 9437184, up: 2359296)
            assert(client.storeTraffic.total(for: key) == total)
            assert(client.topTraffic.first?.rate == total.perSecond(client.storeTraffic.elapsed))
            client.applyStoreFeed(.success(StoreFeed(flows: feed.flows, blocks: [], sampledAt: feed.sampledAt! + 2)))
            assert(client.storeTraffic.total(for: key) == Traffic() && client.topTraffic.isEmpty)
            return
        }
        let mixed = CommandLine.arguments.contains("--mixed")
        if mixed || CommandLine.arguments.contains("--burst") {
            let feed = try StoreFeed.decode(FileHandle.standardInput.readDataToEndOfFile()).get()
            let first = feed.flows.compactMap(\.startedAt).min()!
            let client = Activity()
            client.applyStoreFeed(.success(StoreFeed(flows: [], blocks: [], sampledAt: first - 3)))
            client.applyStoreFeed(.success(StoreFeed(flows: [], blocks: [], sampledAt: first - 1)))
            client.applyStoreFeed(.success(feed))
            let owner = "app:org.thunderguard.qa.peer-app"
            var full = Traffic(down: 1572864, up: 393216)
            let rows = client.processes.flatMap(\.connections)
            assert(rows.filter(\.closed).count == 24 && rows.allSatisfy { !$0.zeroClose })
            assert(rows.count == (mixed ? 25 : 24))
            if mixed {
                let active = rows.filter { !$0.closed }
                assert(active.count == 1 && active[0].endpoint == "127.0.0.1:63243")
                assert(active[0].received == 4096 && active[0].sent == 1024)
                full = full + Traffic(down: 4096, up: 1024)
                assert(client.blockFeedAvailable && client.status == nil)
                assert(client.events.map { $0.direction.rawValue }.sorted() == ["download", "upload"])
                assert(client.events.allSatisfy { $0.rationale == "BitTorrent 文件数据块" })
            }
            assert(rows.filter(\.counterRegressed).count == 3)
            assert(client.storeTraffic.total(for: owner) == full)
            assert(client.topTraffic.first?.id == owner)
            assert(client.topTraffic.first?.rate == full.perSecond(client.storeTraffic.elapsed))
            client.applyStoreFeed(.success(StoreFeed(flows: feed.flows, blocks: [], sampledAt: feed.sampledAt! + 2)))
            assert(client.storeTraffic.total(for: owner) == Traffic() && client.topTraffic.isEmpty)
            return
        }
        if CommandLine.arguments.contains("--snapshot") {
            let payload = FileHandle.standardInput.readDataToEndOfFile()
            let feed = try StoreFeed.decode(payload).get()
            guard let at = feed.sampledAt, let start = feed.flows.first?.startedAt, start <= at,
                  let dns = feed.processes.first, dns.isDelegated == true,
                  dns.id == 264, dns.name == "mDNSResponder",
                  dns.connections.first?.received == 230,
                  dns.groupID == "app:org.thunderguard.qa.peer-app" else {
                fatalError("Store provider snapshot did not round-trip")
            }
            let client = Activity()
            client.applyStoreFeed(.success(feed))
            let app = client.storeCatalog(including: [])[dns.groupID]
            assert(app != nil && app?.name != dns.name && app?.connectionCount == 1)
        }
        // A paired close may arrive a sample after the client closes.
        // Credit only the newly observed tail, once, at any fragment size.
        for prefix in [64384, 56336, 52312] {
            var sampler = StoreTrafficSampler()
            let key = "app:qa"
            _ = sampler.sample(StoreFeed(flows: [], blocks: [], sampledAt: 10))
            func receive(_ at: Int, corrected: Bool) throws -> StoreFeed {
                let counts = corrected ? [65536, 16384] : []
                let row: [String: Any] = [
                    "id": "local-test", "pid": 1, "app": "qa", "name": "Peer", "startedAt": 10.1,
                    "host": "127.0.0.1", "port": "50000", "proto": "TCP", "closed": true,
                    "received": corrected ? 65536 : prefix, "sent": 16384, "peerCounts": counts,
                    "trace": [[1,1,1,0,0,prefix,16384,0,0,prefix,16384]]
                ]
                let data = try JSONSerialization.data(withJSONObject: ["sampledAt": at, "flows": [row], "blocks": []])
                return try StoreFeed.decode(data).get()
            }
            let partial = try receive(11, corrected: false)
            let final = try receive(12, corrected: true)
            assert(sampler.sample(partial).total(for: key) == Traffic(down: Double(prefix), up: 16384))
            assert(sampler.sample(final).total(for: key) == Traffic(down: Double(65536-prefix), up: 0))
            let repeated = try receive(13, corrected: true)
            assert(sampler.sample(repeated).total(for: key) == Traffic())
            let diagnostic = final.flows[0].connection.countDiagnostic!
            assert(diagnostic.contains("本机对端交叉核对") && diagnostic.contains("65536 / 16384"))
            assert(!diagnostic.contains("127.0.0.1") && !diagnostic.contains("local-test"))
        }
        checkObservation()
        let empty = Data(#"{"flows":[],"blocks":[]}"#.utf8)
        let sample = Data(#"""
        {"flows":[{"id":"a","pid":1,"app":"qa","name":"Peer","host":"127.0.0.1","port":"50000","proto":"tcp","received":1,"sent":2}],
         "blocks":[{"app":"qa","process":"Peer","address":"127.0.0.1","port":"50001","timestamp":999,
                    "direction":"upload","reason":"bt-file","detail":"piece"},
                   {"app":"qa","process":"Peer","address":"127.0.0.1","port":"50002","timestamp":1001,
                    "direction":"download","reason":"bt-file","detail":"piece"}]}
        """#.utf8)
        // Missing/null flags were valid before build 32. Reject arbitrary
        // numbers, strings and malformed fields instead of dropping a row.
        func withField(_ field: String) -> Result<StoreFeed, StoreFeedError> {
            let json = String(decoding: sample, as: UTF8.self)
            return StoreFeed.decode(Data(json.replacingOccurrences(of: #""sent":2"#, with: field).utf8))
        }
        for field in [#""sent":2"#, #""sent":2,"closed":null"#] {
            let legacy = try withField(field).get()
            assert(legacy.flows.count == 1 && legacy.flows[0].closed == nil)
        }
        for field in [#""sent":2,"closed":2"#, #""sent":2,"closed":-1"#, #""sent":2,"closed":0.5"#,
                      #""sent":2,"closed":"false""#, #""sent":"2","closed":0"#,
                      #""sent":2,"closed":0,"counterRegressed":1"#] {
            assert(failure(withField(field)) == .invalidSnapshot)
        }
        let errors: [(String, Int, StoreFeedError)] = [
            (NSCocoaErrorDomain, NSXPCConnectionCodeSigningRequirementFailure, .signature),
            (NSCocoaErrorDomain, NSXPCConnectionInterrupted, .interrupted),
            (NSCocoaErrorDomain, NSXPCConnectionInvalid, .unavailable),
            (NSCocoaErrorDomain, NSXPCConnectionReplyInvalid, .invalidSnapshot),
            (NSURLErrorDomain, NSURLErrorTimedOut, .timeout),
            ("unknown", NSXPCConnectionInterrupted, .other(NSXPCConnectionInterrupted))
        ]
        for (domain, code, expected) in errors {
            let err = NSError(domain: domain, code: code, userInfo: [NSLocalizedDescriptionKey: "private endpoint"])
            assert(failure(StoreFeed.decode(empty, error: err)) == expected)
            assert(!expected.message.contains("private endpoint"))
        }
        assert(Set(errors.map { $0.2.message }).count == errors.count)
        for invalid in [nil, Data(), Data("{}".utf8), empty + Data(repeating: 32, count: 800_001)] {
            assert(failure(StoreFeed.decode(invalid)) == .invalidSnapshot)
        }
        let missingConfig = await StoreFeed.read()
        assert(failure(missingConfig) == .configuration)

        // Exercise the real Objective-C proxy and error callback without
        // contacting an installed provider or changing any filter settings.
        let requirement = PGStorePeerRequirement(.filter, "TESTTEAM01", "org.thunderguard.firewall.store.filter")!
        let missing: Result<StoreFeed, StoreFeedError> = await withCheckedContinuation { finish in
            PGReadStoreFeed("org.thunderguard.qa.missing." + UUID().uuidString, requirement) { data, error in
                finish.resume(returning: StoreFeed.decode(data, error: error as NSError?))
            }
        }
        assert([StoreFeedError.unavailable, .interrupted].contains(failure(missing)))

        let activity = Activity()
        assert(activity.feedNotice(configured: false).contains("未启用"))
        activity.applyStoreFeed(StoreFeed.decode(empty))
        assert(activity.blockFeedAvailable && activity.events.isEmpty && activity.status == nil)
        let now = Date(timeIntervalSince1970: 1002)
        activity.applyStoreFeed(StoreFeed.decode(sample), now: now)
        assert(activity.processes.count == 1 && activity.events.count == 2)
        assert(activity.events.map(\.verdictTitle) == ["已拦截 BT 上传", "已拦截 BT 下载"])
        assert(activity.events.allSatisfy { $0.rationale == "BitTorrent 文件数据块" })
        activity.applyStoreFeed(.failure(.interrupted), now: now.addingTimeInterval(2))
        assert(!activity.blockFeedAvailable && activity.events.count == 2 && activity.processes.isEmpty)
        assert(activity.topTraffic.isEmpty && activity.lastSnapshot == now)
        assert(activity.feedNotice(configured: true).contains("缓存"))
        activity.applyStoreFeed(.failure(.timeout), now: Date(timeIntervalSince1970: 1600))
        assert(activity.events.map(\.port) == ["50002"])
        activity.applyStoreFeed(.failure(.signature), now: Date(timeIntervalSince1970: 1602))
        assert(activity.events.isEmpty && activity.feedNotice(configured: true).contains("次数未知"))
        activity.applyStoreFeed(StoreFeed.decode(empty))
        assert(activity.blockFeedAvailable && activity.status == nil && activity.events.isEmpty)
    }
}

extension StoreClientTests {
    @MainActor static func checkObservation() {
        let qa = "org.thunderguard.qa.peer-app"
        let group = "app:" + qa
        let suite = "org.thunderguard.qa.identity." + UUID().uuidString
        let prefs = UserDefaults(suiteName: suite)!
        defer { prefs.removePersistentDomain(forName: suite) }
        let resolver = StoreAppIdentityResolver(defaults: prefs, lookup: { _ in nil })
        func row(_ id: String, _ owner: String, _ name: String, _ down: Int64, _ up: Int64,
                 direct: Bool? = false, start: Double? = nil) -> StoreFeed.Flow {
            .init(id: id, pid: direct == true ? 27219 : 264, app: owner, name: name,
                  isDelegated: direct.map { !$0 }, startedAt: start, host: "127.0.0.1", port: "53",
                  proto: direct == true ? "TCP" : "UDP", received: down, sent: up)
        }
        func feed(_ at: Double, _ rows: [StoreFeed.Flow]) -> StoreFeed {
            .init(flows: rows, blocks: [], sampledAt: at)
        }
        let dns = row("dns", qa, "mDNSResponder", 20, 4)
        let probe = row("tcp", qa, "TonTonPeerProbe", 40, 30, direct: true)
        let old = row("old", qa, "mDNSResponder", 1, 2, direct: nil)
        let service = row("shared", "other", "helper", 70, 10)
        let running = MonitoredApp(id: group, name: "Running QA", appID: qa)
        func title(_ rows: [StoreFeed.Flow], _ apps: [MonitoredApp] = []) -> String? {
            resolver.catalog(running: apps, processes: feed(100, rows).processes, events: [])[group]?.name
        }
        assert(title([dns]) == qa && title([old]) == qa)
        assert(title([dns, probe]) == "TonTonPeerProbe")
        assert(title([probe, dns]) == "TonTonPeerProbe")
        assert(title([dns], [running]) == "Running QA")
        let installed = StoreAppIdentityResolver(defaults: prefs, lookup: { _ in .init(name: "Installed QA") })
        assert(installed.catalog(running: [], processes: feed(1, [dns, probe]).processes, events: [])[group]?.name == "Installed QA")
        resolver.remember("TonTon Peer QA", for: qa)
        assert(title([dns, probe], [running]) == "TonTon Peer QA")
        let reloaded = StoreAppIdentityResolver(defaults: prefs, lookup: { _ in nil })
        assert(reloaded.owner(qa).name == "TonTon Peer QA")
        let block = BlockEvent(app: qa, process: "TonTonPeerProbe", address: "127.0.0.1", port: "58564",
                               timestamp: 100, direction: .upload, reason: "bt-file", detail: "piece")
        let catalog = resolver.catalog(running: [], processes: feed(100, [dns, probe, service]).processes, events: [block])
        assert(catalog[group]?.connectionCount == 2 && catalog[group]?.icon == nil)
        assert(catalog[group]?.processes.contains { $0.name == "mDNSResponder" && $0.isDelegated == true } == true)
        assert(catalog[block.groupID]?.name == "TonTon Peer QA")
        assert(resolver.catalog(running: [], processes: [], events: [block])[group]?.name == "TonTon Peer QA")
        resolver.remember(nil, for: qa)
        assert(title([dns]) == qa)
        let unknown = row("unknown", "", "helper", 1, 2)
        assert(resolver.catalog(running: [], processes: feed(1, [unknown]).processes, events: [])["process:helper"]?.name == "helper")

        var sampler = StoreTrafficSampler()
        assert(sampler.sample(feed(100, [dns, probe, service])).bytes.isEmpty)
        let dns2 = row("dns", qa, "mDNSResponder", 26, 7)
        let other = row("shared", "other", "helper", 90, 22)
        let short = row("new", qa, "TonTonPeerProbe", 42, 5, direct: true, start: 101)
        let sample = sampler.sample(feed(102, [other, short, dns2, old]))
        // The earlier TCP flow expired. Two apps still share PID 264.
        assert(sample.total(for: group) == Traffic(down: 48, up: 8))
        assert(sample.total(for: "app:other") == Traffic(down: 20, up: 12))
        assert(sample.total(for: nil) == Traffic(down: 68, up: 20))
        let rank = sample.ranking(in: catalog)
        assert(rank.count == 2 && rank[0].name == "TonTon Peer QA" && rank[0].id == group)
        assert(rank[0].rate == Traffic(down: 24, up: 4))
        assert(rank[1].name == "other" && rank[1].rate == Traffic(down: 10, up: 6))
        assert(sampler.sample(feed(104, [dns2, short, other])).total(for: nil) == Traffic())
        assert(sampler.sample(feed(106, [dns])).total(for: nil) == Traffic())
        assert(sampler.sample(feed(180, [dns2, other])).bytes.isEmpty)

        // The first close can arrive several polls after a very short flow.
        var burst = StoreTrafficSampler()
        _ = burst.sample(feed(100, []))
        _ = burst.sample(feed(102, []))
        let closed = (0..<24).map { i in
            row("tcp-\(i)", qa, "Peer", 65536, 16384, direct: true, start: 100.5)
        }
        let full = Traffic(down: 1572864, up: 393216)
        let delayed = burst.sample(feed(104, closed))
        assert(delayed.total(for: group) == full)
        assert(delayed.ranking(in: catalog).first?.rate == full.perSecond(2))
        assert(burst.sample(feed(106, [])).bytes.isEmpty)
        assert(burst.sample(feed(108, closed)).total(for: group) == Traffic())

        // A lower report must never lower the next baseline in either direction.
        let first = row("tcp-0", qa, "Peer", 0, 17000, direct: true, start: 100.5)
        let second = row("tcp-0", qa, "Peer", 66000, 0, direct: true, start: 100.5)
        assert(burst.sample(feed(110, [first])).total(for: group) == Traffic(down: 0, up: 616))
        assert(burst.sample(feed(112, [second])).total(for: group) == Traffic(down: 464, up: 0))
        assert(burst.sample(feed(114, [second, first])).total(for: group) == Traffic())
        assert(burst.sample(feed(116, [first, second])).total(for: group) == Traffic())
        assert(burst.sample(feed(118, closed)).total(for: group) == Traffic())
        assert(burst.sample(feed(150, closed)).bytes.isEmpty)
        assert(burst.sample(feed(152, [row("old", qa, "Peer", 70, 80, start: 149)])).total(for: nil) == Traffic())
        assert(burst.sample(feed(154, [row("unknown", qa, "Peer", 80, 90)])).total(for: nil) == Traffic())

        var zero = row("close", qa, "Peer", 0, 0, direct: true, start: 155)
        zero.closed = true
        assert(zero.connection.zeroClose && !zero.connection.counterRegressed)
        assert(burst.sample(feed(156, [zero])).total(for: nil) == Traffic())
        let late = row("close", qa, "Peer", 123, 456, direct: true, start: 155)
        assert(burst.sample(feed(156.1, [late])).bytes.isEmpty)
        assert(burst.sample(feed(153, [late])).bytes.isEmpty)
        assert(burst.sample(feed(158, [late])).total(for: group) == Traffic(down: 123, up: 456))
        assert(burst.sample(feed(160, [late])).total(for: group) == Traffic())
        let activity = Activity()
        activity.applyStoreFeed(.success(feed(100, [dns, probe])))
        activity.applyStoreFeed(.success(feed(102, [dns2, short])))
        let name = activity.storeCatalog(including: [qa])[group]!.name
        assert(name != "mDNSResponder" && activity.topTraffic.first?.name == name)
        assert(activity.storeTraffic.total(for: group) == sample.total(for: group))
        activity.applyStoreFeed(.failure(.interrupted))
        assert(activity.topTraffic.isEmpty && activity.storeTraffic.bytes.isEmpty)
        activity.applyStoreFeed(.success(feed(104, [dns2, short])))
        assert(activity.topTraffic.isEmpty && activity.storeTraffic.bytes.isEmpty)
    }
}
