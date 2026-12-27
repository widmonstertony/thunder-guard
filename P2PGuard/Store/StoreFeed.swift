import Foundation

struct StoreFeed: Decodable {
    struct Flow: Decodable {
        let id: String
        let pid: Int32
        let app: String
        let name: String
        let isDelegated: Bool?
        let startedAt: TimeInterval?
        let host: String
        let port: String
        let proto: String
        let received: Int64
        let sent: Int64
        var closed: Bool?
        var counterRegressed: Bool?
        var supplemented: Bool?
        var trace: [[Int64]]?
        var callbackTrace: [[Int64]]?
        var peerCounts: [Int64]?

        var connection: AppConnection {
            let endpoint = host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
            return .init(protocolName: proto, path: id, endpoint: endpoint, received: received, sent: sent,
                         closed: closed == true, counterRegressed: counterRegressed == true,
                         supplemented: supplemented == true, trace: trace ?? [], peerCounts: peerCounts ?? [])
        }
    }
    let flows: [Flow]
    let blocks: [BlockEvent]
    let sampledAt: TimeInterval?

    private struct ProcessKey: Hashable {
        let pid: Int32
        let app: String
        let name: String
        let delegated: Bool?
    }
    var processes: [NetworkProcess] {
        let groups = Dictionary(grouping: flows) {
            ProcessKey(pid: $0.pid, app: $0.app, name: $0.name, delegated: $0.isDelegated)
        }
        return groups.values.compactMap { rows in
            guard let first = rows.first else { return nil }
            return .init(id: first.pid, name: first.name, connections: rows.map(\.connection),
                         appID: first.app.isEmpty ? nil : first.app, isDelegated: first.isDelegated)
        }.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    static func read() async -> Result<Self, StoreFeedError> {
        let info = Bundle.main.infoDictionary ?? [:]
        guard let service = info["PGFeedService"] as? String, !service.isEmpty,
              let requirement = PGStorePeerRequirement(.filter, info["PGSigningTeam"] as? String,
                                                       info["PGFilterIdentifier"] as? String) else {
            return .failure(.configuration)
        }
        return await withCheckedContinuation { finish in
            PGReadStoreFeed(service, requirement) { data, error in
                finish.resume(returning: decode(data, error: error as NSError?))
            }
        }
    }

    static func decode(_ data: Data?, error: NSError? = nil) -> Result<Self, StoreFeedError> {
        if let error { return .failure(StoreFeedError(error)) }
        guard let data, data.count <= 800_000, let feed = try? JSONDecoder().decode(Self.self, from: data)
        else { return .failure(.invalidSnapshot) }
        return .success(feed)
    }
}

extension StoreFeed.Flow {
    private enum CodingKeys: String, CodingKey {
        case id, pid, app, name, isDelegated, startedAt, host, port, proto, received, sent, closed, counterRegressed, supplemented, trace, callbackTrace, peerCounts
    }

    init(from decoder: Decoder) throws {
        let row = try decoder.container(keyedBy: CodingKeys.self)
        id = try row.decode(String.self, forKey: .id)
        pid = try row.decode(Int32.self, forKey: .pid)
        app = try row.decode(String.self, forKey: .app)
        name = try row.decode(String.self, forKey: .name)
        isDelegated = try row.decodeIfPresent(Bool.self, forKey: .isDelegated)
        startedAt = try row.decodeIfPresent(TimeInterval.self, forKey: .startedAt)
        host = try row.decode(String.self, forKey: .host)
        port = try row.decode(String.self, forKey: .port)
        proto = try row.decode(String.self, forKey: .proto)
        received = try row.decode(Int64.self, forKey: .received)
        sent = try row.decode(Int64.self, forKey: .sent)
        counterRegressed = try row.decodeIfPresent(Bool.self, forKey: .counterRegressed)
        supplemented = try? row.decode(Bool.self, forKey: .supplemented)
        trace = try? row.decode([[Int64]].self, forKey: .trace)
        peerCounts = try? row.decode([Int64].self, forKey: .peerCounts)
        callbackTrace = try? row.decode([[Int64]].self, forKey: .callbackTrace)

        // Build 32 boxed an Objective-C comparison as a number. Limit
        // compatibility to this field and the two possible flag values.
        do {
            closed = try row.decodeIfPresent(Bool.self, forKey: .closed)
        } catch DecodingError.typeMismatch {
            let flag = try row.decode(Int.self, forKey: .closed)
            guard flag == 0 || flag == 1 else {
                throw DecodingError.dataCorruptedError(forKey: .closed, in: row, debugDescription: "Invalid closed flag")
            }
            closed = flag == 1
        }
    }
}

enum StoreFeedError: Error, Equatable {
    case configuration, signature, interrupted, unavailable, timeout, invalidSnapshot
    case other(Int)

    init(_ error: NSError) {
        switch (error.domain, error.code) {
        case (NSCocoaErrorDomain, NSXPCConnectionCodeSigningRequirementFailure): self = .signature
        case (NSCocoaErrorDomain, NSXPCConnectionInterrupted): self = .interrupted
        case (NSCocoaErrorDomain, NSXPCConnectionInvalid): self = .unavailable
        case (NSCocoaErrorDomain, NSXPCConnectionReplyInvalid): self = .invalidSnapshot
        case (NSURLErrorDomain, NSURLErrorTimedOut): self = .timeout
        default: self = .other(error.code)
        }
    }

    // Avoid logging NSError.userInfo, peer-supplied text or endpoint data.
    var diagnostic: String {
        switch self {
        case .signature: return "NSCocoaErrorDomain/4102"
        case .interrupted: return "NSCocoaErrorDomain/4097"
        case .unavailable: return "NSCocoaErrorDomain/4099"
        case .timeout: return "NSURLErrorDomain/-1001"
        default: return String(describing: self)
        }
    }

    var message: String {
        switch self {
        case .configuration: return "商店版记录服务配置无效，请重新安装完整的商店版。"
        case .signature: return "App 与过滤扩展的签名校验失败，请确认两者来自同一商店版安装包。"
        case .interrupted: return "记录连接中断，正在重试。若持续中断，请检查 App 与扩展的版本和签名。"
        case .unavailable: return "记录服务不可用，请检查网络扩展是否已启用并更新到同一构建。"
        case .timeout: return "读取拦截和连接记录超时，正在重试。"
        case .invalidSnapshot: return "扩展返回的记录格式或大小异常，请检查 App 与扩展的版本。"
        case .other(let code): return "读取扩展记录失败（错误 \(code)），正在重试。"
        }
    }
}

struct StoreTrafficSample {
    var elapsed: TimeInterval = 0
    var bytes: [String: Traffic] = [:]

    func total(for group: String?) -> Traffic {
        if let group { return bytes[group] ?? Traffic() }
        return bytes.values.reduce(Traffic(), +)
    }

    func ranking(in apps: [String: MonitoredApp]) -> [AppTraffic] {
        guard elapsed > 0 else { return [] }
        return bytes.compactMap { id, value -> AppTraffic? in
            guard value.total > 0, let owner = apps[id] else { return nil }
            return AppTraffic(id: id, name: owner.name, rate: value.perSecond(elapsed))
        }.sorted { $0.rate.total > $1.rate.total }.prefix(8).map { $0 }
    }
}

struct StoreTrafficSampler {
    private struct Key: Hashable {
        let owner: String
        let flow: String
    }
    private struct Baseline {
        var counts: Traffic
        var seen: TimeInterval
    }

    // Match the provider's recent-flow window. Brief omissions must not
    // turn a repeated close into a second transfer.
    private static let retention: TimeInterval = 18
    private var previous: [Key: Baseline] = [:]
    private var last: TimeInterval?
    private var observingSince: TimeInterval = 0

    mutating func sample(_ feed: StoreFeed) -> StoreTrafficSample {
        let now = feed.sampledAt ?? ProcessInfo.processInfo.systemUptime
        let elapsed = now - (last ?? now)
        // Ignore a duplicate, stale or closely spaced poll without consuming
        // the next interval's bytes or moving its starting time backwards.
        if last != nil && elapsed < 0.2 { return StoreTrafficSample() }
        let valid = last != nil && elapsed <= 15
        if !valid {
            observingSince = now
            previous.removeAll(keepingCapacity: true)
        }
        let cutoff = now - Self.retention
        previous = previous.filter { $0.value.seen >= cutoff }
        var result = StoreTrafficSample()
        if valid { result.elapsed = elapsed }
        for row in feed.flows {
            let owner = row.app.isEmpty ? "process:" + row.name : "app:" + row.app
            let key = Key(owner: owner, flow: row.id)
            let old = previous[key]?.counts
            let baseline = old ?? Traffic()
            let counts = Traffic(down: max(baseline.down, Double(row.received)),
                                 up: max(baseline.up, Double(row.sent)))
            previous[key] = Baseline(counts: counts, seen: now)
            guard valid else { continue }
            // The first report may arrive several polls after the socket opened.
            // Never backfill a pre-existing connection or a previous session.
            if old == nil {
                guard let start = row.startedAt, start >= max(observingSince, cutoff), start <= now else { continue }
            }
            let delta = Traffic.delta(now: counts, previous: baseline)
            if delta.total > 0 {
                result.bytes[owner] = (result.bytes[owner] ?? Traffic()) + delta
            }
        }
        // Bound memory even under rapid churn. Each feed holds at most 1024
        // rows. After eviction, only backfill newly opened sockets.
        if previous.count > 2048 {
            previous = previous.filter { $0.value.seen == now }
            observingSince = now
        }
        last = now
        return result
    }
}
