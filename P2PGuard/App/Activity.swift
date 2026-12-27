import AppKit
import SwiftUI
#if PG_STORE
import OSLog
#endif

struct AppConnection: Identifiable, Hashable {
    var id: String { protocolName + " " + path }
    let protocolName: String
    let path: String
    let endpoint: String
    let received: Int64
    let sent: Int64
#if PG_STORE
    var closed = false
    var counterRegressed = false
    var supplemented = false
    var trace: [[Int64]] = []
    var peerCounts: [Int64] = []

    var countDiagnostic: String? {
        var events = trace.suffix(3).compactMap { event -> String? in
            guard event.count == 11 else { return nil }
            let kind = event[2] == 0 ? "统计" : event[2] == 1 ? "关闭" : "回调"
            func pair(_ i: Int) -> String {
                event[i] < 0 ? "—" : "\(event[i]) / \(event[i + 1])"
            }
            return "#\(event[0]) · \(event[1]) \(kind)\n系统 \(pair(3))　回调 \(pair(5))\n合并 \(pair(7)) → \(pair(9))"
        }
        if peerCounts.count == 2 {
            events.append("本机对端交叉核对　\(peerCounts[0]) / \(peerCounts[1])\n最终计数　\(received) / \(sent)")
        }
        guard !events.isEmpty else { return nil }
        return "下载 / 上传（字节）　— 表示无此来源\n\n" + events.joined(separator: "\n\n")
    }
    var zeroClose: Bool { closed && received == 0 && sent == 0 }
#endif
}

struct NetworkProcess: Identifiable {
    let id: Int32
    let name: String
    var connections: [AppConnection] = []
    var appID: String?
#if PG_STORE
    var isDelegated: Bool?
#endif
    var groupID: String { appID.map { "app:" + $0 } ?? "process:" + name }
}

struct MonitoredApp: Identifiable {
    let id: String
    let name: String
    var appID: String?
    var icon: NSImage?
    var processes: [NetworkProcess] = []
    var connectionCount: Int { processes.reduce(0) { $0 + $1.connections.count } }
}

struct AppTraffic: Identifiable {
    let id: String
    let name: String
    var rate: Traffic
}

struct BlockEvent: Identifiable, Decodable {
    var id: String { "\(timestamp)-\(process)-\(address)-\(port)-\(direction.rawValue)" }
    let app: String
    let process: String
    let address: String
    let port: String
    let timestamp: TimeInterval
    let direction: Direction
    let reason: String
    let detail: String?
    var appID: String? { app == "thunder" ? GuardPolicy.thunderID : app.isEmpty ? nil : app }
    var groupID: String { appID.map { "app:" + $0 } ?? "process:" + process }
    enum Direction: String, Decodable { case upload, download, connection }
    var endpoint: String { guard !address.isEmpty else { return "—" }; return address.contains(":") ? "[\(address)]:\(port)" : "\(address):\(port)" }
    var isFile: Bool { reason == "bt-file" && direction != .connection }
    var verdictTitle: String {
        if isFile { return direction == .upload ? "已拦截 BT 上传" : "已拦截 BT 下载" }
        switch reason {
        case "bt-control": return "已拦截 BT 控制消息"
        case "inspection-offset", "inspection-capacity": return "已拒绝检查异常的连接"
        default: return "已拒绝 IP 直连"
        }
    }
    var rationale: String {
        if isFile {
            switch detail {
            case "request": return "BitTorrent 文件块请求"
            case "piece": return "BitTorrent 文件数据块"
            default: return "识别到 BitTorrent 文件传输"
            }
        }
        switch reason {
        case "inspection-offset": return "数据不连续，无法安全判断"
        case "inspection-capacity": return "检查容量已满"
        case "bt-control": return "文件传输控制消息"
        default: return "直连未识别为受支持的清单或域名服务"
        }
    }
}

@MainActor final class Activity: ObservableObject {
    @Published private(set) var processes: [NetworkProcess] = []
    @Published private(set) var runningApps: [MonitoredApp] = []
    @Published private(set) var events: [BlockEvent] = []
    @Published private(set) var status: String?
    @Published private(set) var topTraffic: [AppTraffic] = []
    @Published private(set) var blockFeedAvailable = false
#if PG_STORE
    @Published private(set) var legacyDashboardRunning = false
    private static let logger = Logger(subsystem: "org.thunderguard.firewall.store", category: "feed")
    private var feedError: StoreFeedError?
    private(set) var lastSnapshot: Date?
    private let identity = StoreAppIdentityResolver()
    private var owners: [String: MonitoredApp] = [:]
    private var samplerState = StoreTrafficSampler()
    @Published private(set) var storeTraffic = StoreTrafficSample()

    func storeCatalog(including ids: Set<String>) -> [String: MonitoredApp] {
        var result = owners
        for id in ids where result["app:" + id] == nil {
            result["app:" + id] = identity.owner(id)
        }
        return result
    }

    func rememberStoreName(_ name: String?, for id: String) {
        identity.remember(name, for: id)
        refreshStoreOwners()
    }

    private func refreshStoreOwners() {
        owners = identity.catalog(running: runningApps, processes: processes,
                                  events: events.filter { !$0.process.hasPrefix("GuardPeer-") })
        topTraffic = storeTraffic.ranking(in: owners)
    }

    func applyStoreFeed(_ result: Result<StoreFeed, StoreFeedError>, now: Date = Date()) {
        switch result {
        case .success(let feed):
            processes = feed.processes
            storeTraffic = samplerState.sample(feed)
            events = feed.blocks
            lastSnapshot = now
            feedError = nil
            status = nil
            blockFeedAvailable = true
        case .failure(let error):
            if feedError != error {
                let build = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "?"
                Self.logger.error("Store feed build=\(build, privacy: .public) error=\(error.diagnostic, privacy: .public)")
            }
            feedError = error
            blockFeedAvailable = false
            status = error.message
            processes = []
            samplerState = StoreTrafficSampler()
            storeTraffic = StoreTrafficSample()
            events.removeAll { $0.timestamp < now.timeIntervalSince1970 - 600 }
        }
        refreshStoreOwners()
    }

    func feedNotice(configured: Bool) -> String {
        let reason = configured ? (status ?? "正在连接过滤扩展。") : "商店版过滤器未启用。"
        guard let lastSnapshot, !events.isEmpty else { return reason + "当前拦截次数未知。" }
        return reason + "仅显示缓存记录，最后更新于" + lastSnapshot.formatted(date: .omitted, time: .standard) + "。"
    }
#endif
    private var sampling = false
    private var reader: Task<Void, Never>?
    private var sampler: Task<Void, Never>?
#if !PG_STORE
    private var lastSample: TimeInterval?
    private var lastCounts: [String: Traffic] = [:]

#endif
    func sample() async {
        guard !sampling else { return }
        sampling = true
        defer { sampling = false }
        let observed = NSWorkspace.shared.runningApplications
        runningApps = observed.compactMap { app in
            guard app.activationPolicy == .regular, let id = app.bundleIdentifier else { return nil }
            return MonitoredApp(id: "app:" + id, name: app.localizedName ?? id, appID: id, icon: app.icon)
        }
#if PG_STORE
        let legacyRunning = observed.contains { $0.bundleIdentifier == "org.thunderguard.firewall.app" }
        if legacyDashboardRunning != legacyRunning { legacyDashboardRunning = legacyRunning }
        applyStoreFeed(await StoreFeed.read())
#else
        do {
            let snapshot = try await Task.detached(priority: .utility) { try Self.networkSnapshot() }.value
            let ids = observed.reduce(into: [Int32: String]()) { result, app in
                result[app.processIdentifier] = app.bundleIdentifier
            }
            let thunderRunning = observed.contains { $0.bundleIdentifier == GuardPolicy.thunderID }
            let updated = snapshot.map { process in
                var process = process
                process.appID = ids[process.id]
                if process.appID == nil, thunderRunning,
                   ["Thunder", "迅雷", "DownloadService", "XLEmbeddedPlayer", "ThunderHelper"].contains(process.name) {
                    process.appID = GuardPolicy.thunderID
                }
                return process
            }
            updateTraffic(updated)
            processes = updated
            status = nil
        } catch { status = "暂时无法读取系统连接。"; topTraffic = []; lastCounts = [:] }
#endif
    }

    func start() {
        if sampler == nil {
            sampler = Task { [weak self] in
                while !Task.isCancelled {
                    await self?.sample()
                    try? await Task.sleep(for: .seconds(2))
                }
            }
        }
#if !PG_STORE
        guard reader == nil else { return }
        reader = Task { [weak self] in
            while !Task.isCancelled {
                let evidence = await Task.detached(priority: .utility) { Self.readEvidence() }.value
                if let evidence { self?.events = evidence }
                self?.blockFeedAvailable = evidence != nil
                try? await Task.sleep(for: .seconds(5))
            }
        }
#endif
    }

#if !PG_STORE
    private func updateTraffic(_ snapshot: [NetworkProcess]) {
        let now = ProcessInfo.processInfo.systemUptime
        let elapsed = lastSample.map { now - $0 } ?? 0
        lastSample = now
        let names = runningApps.reduce(into: [String: String]()) { $0[$1.id] = $1.name }
        var fresh: [String: Traffic] = [:]
        var groups: [String: AppTraffic] = [:]
        for process in snapshot {
            for flow in process.connections {
                let key = "\(process.id):\(process.groupID):\(flow.id)"
                let value = Traffic(down: Double(flow.received), up: Double(flow.sent))
                fresh[key] = value
                guard (0.2...15).contains(elapsed), let old = lastCounts[key] else { continue }
                let rate = Traffic.delta(now: value, previous: old).perSecond(elapsed)
                guard rate.total > 0 else { continue }
                let id = process.groupID
                groups[id, default: .init(id: id, name: names[id] ?? process.name, rate: Traffic())].rate =
                    (groups[id]?.rate ?? .init()) + rate
            }
        }
        lastCounts = fresh
        topTraffic = groups.values.sorted { $0.rate.total > $1.rate.total }.prefix(8).map { $0 }
    }

    private nonisolated static func run(_ command: String, _ arguments: [String]) throws -> String {
        let process = Process()
        let output = Pipe()
        process.executableURL = URL(fileURLWithPath: command)
        process.arguments = arguments
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        try process.run()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { throw CocoaError(.fileReadUnknown) }
        return String(decoding: data, as: UTF8.self)
    }

    private nonisolated static func readEvidence() -> [BlockEvent]? {
        guard let log = try? run("/usr/bin/log", ["show", "--last", "10m", "--style", "compact", "--predicate",
            #"subsystem == "org.thunderguard.firewall" AND category == "packet-evidence" AND eventMessage BEGINSWITH "P2PGUARD_BLOCK ""#])
        else { return nil }
        let decoder = JSONDecoder()
        var counts: [VerdictKind: Int] = [:]
        var retained: [BlockEvent] = []
        for line in log.split(separator: "\n").reversed() {
            guard let tag = line.range(of: "P2PGUARD_BLOCK "),
                  let event = try? decoder.decode(BlockEvent.self, from: Data(line[tag.upperBound...].utf8)) else { continue }
            let kind: VerdictKind = event.isFile ? (event.direction == .upload ? .upload : .download) : .other
            guard counts[kind, default: 0] < 250 else { continue }
            counts[kind, default: 0] += 1
            retained.append(event)
            if retained.count == 750 { break }
        }
        return retained
    }

    private nonisolated static func networkSnapshot() throws -> [NetworkProcess] {
        let output = try run("/usr/bin/nettop", ["-n", "-L", "1", "-x"])
        var groups: [NetworkProcess] = []
        for line in output.split(separator: "\n").dropFirst() {
            let columns = line.split(separator: ",", omittingEmptySubsequences: false)
            guard columns.count >= 6 else { continue }
            let label = columns[1].trimmingCharacters(in: .whitespaces)
            if let arrow = label.range(of: "<->"), let space = label.firstIndex(of: " "), !groups.isEmpty {
                let remote = label[arrow.upperBound...]
                guard !remote.isEmpty && !remote.hasPrefix("*") else { continue }
                let item = AppConnection(protocolName: String(label[..<space]), path: String(label[space...]),
                    endpoint: String(remote), received: Int64(columns[4]) ?? 0, sent: Int64(columns[5]) ?? 0)
                groups[groups.count - 1].connections.append(item)
            } else if let dot = label.lastIndex(of: "."), let pid = Int32(label[label.index(after: dot)...]) {
                groups.append(NetworkProcess(id: pid, name: String(label[..<dot])))
            }
        }
        return groups.filter { !$0.connections.isEmpty }.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }
#endif
}
