import UIKit
import NetworkExtension

struct Source: Identifiable {
    let id: String
    let name: String
    let bundle: String
    let keys: [String]
    let service: Bool
    let enabled: Bool
    let connections: Int
    let checks: Int
    let drops: Int
    let seen: Date?
    let checked: Date?
    let dropped: Date?
    let since: Date
    let places:[Destination]
    var confirmed: Bool { (checked ?? .distantPast) >= since }
    var searchable: String { ([name, bundle] + keys).joined(separator: " ") }
    var displayName: String {
        if let first = name.range(of: "-55554944") {return String(name[..<first.lowerBound])}
        return name
    }
    var recommended: Bool { ["com.xunlei.mvideo","com.xunlei.mbox","com.quark.browser"].contains(bundle) }
}

@MainActor final class GuardModel: ObservableObject {
    @Published var entries: [Source] = []
    @Published var power = false
    @Published var loaded = false
    @Published var busy = false
    @Published var problem: String?
    @Published var message: String?
    private var catalog: [[String:String]] = []
    private var snapshot: Data?
    private var savedRules: Data?
    private let group = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier:"group.org.thunderguard.ipad.system")
    private let manager = NEFilterManager.shared()
    private var enabledSince: Date { UserDefaults.standard.object(forKey:"filter.since") as? Date ?? .distantPast }
    private var rulesURL: URL? { group?.appendingPathComponent("Rules.plist") }
    private var eventsURL: URL? { group?.appendingPathComponent("Events.plist") }
    var active: [Source] { entries.filter { $0.enabled } }
    var operational: Bool { power && loaded && !busy }
    var state: String {
        if busy {return "正在确认"}
        if !loaded {return "过滤不可用"}
        if !power {return "过滤已关闭"}
        return active.isEmpty ? "未选择 App" : "已开启 \(active.count) 个"
    }
    func load() {
        if busy {return}
        busy = true
        manager.loadFromPreferences { [weak self] error in
            DispatchQueue.main.async {
                guard let self else {return}
                self.busy = false
                self.loaded = error == nil && self.group != nil
                self.power = self.loaded && self.manager.isEnabled
                self.problem = error?.localizedDescription ?? (self.group == nil ? "无法打开共享规则目录" : nil)
                self.refresh(force:true)
            }
        }
        catalog = PGApplicationCatalog()
        refresh(force:true)
    }
    func powerChange(_ desired:Bool) {
        guard loaded && !busy && desired != power else {return}
        busy = true
        if desired && manager.providerConfiguration == nil {
            let cfg = NEFilterProviderConfiguration()
            cfg.filterSockets = true
            cfg.filterBrowsers = false
            cfg.organization = "TonTon P2PGuard"
            manager.providerConfiguration = cfg
            manager.localizedDescription = "TonTon P2PGuard"
        }
        let requested = Date()
        manager.isEnabled = desired
        manager.saveToPreferences { [weak self] error in
            DispatchQueue.main.async {
                guard let self else {return}
                self.busy = false
                if let error {self.message = "未能保存系统设置，\(error.localizedDescription)"}
                else if desired {UserDefaults.standard.set(requested,forKey:"filter.since")}
                self.load()
            }
        }
    }
    private func rules(_ url:URL) throws -> [String:Bool] {
        guard FileManager.default.fileExists(atPath:url.path) else {return [:]}
        return try PropertyListDecoder().decode([String:Bool].self,from:Data(contentsOf:url))
    }
    func set(_ id:String,_ desired:Bool) {
        guard operational,let url = rulesURL,let item = entries.first(where:{$0.id == id}) else {return}
        do {
            var changed = try rules(url)
            let requested = Date()
            for key in item.keys {changed[key] = desired}
            let encoder = PropertyListEncoder()
            encoder.outputFormat = .xml
            try encoder.encode(changed).write(to:url,options:.atomic)
            guard try rules(url) == changed else {throw CocoaError(.fileWriteUnknown)}
            if desired {
                for key in item.keys {UserDefaults.standard.set(requested,forKey:"selected."+key)}
            }
        } catch {message = "规则保存失败，请重试。\(error.localizedDescription)"}
        refresh(force:true)
    }
    func refresh(force:Bool = false) {
        guard let rulesURL, let eventsURL else {return}
        let data = try? Data(contentsOf:eventsURL)
        let policy = try? Data(contentsOf:rulesURL)
        if !force && data == snapshot && policy == savedRules {return}
        guard let selection = try? rules(rulesURL) else {
            problem = "暂时无法读取 App 规则，请重新载入。"
            loaded = false
            return
        }
        typealias Event = [String:Any]
        var events = [String:Event]()
        if let data {
            guard let decoded = (try? PropertyListSerialization.propertyList(from:data,format:nil)) as? [String:Event] else {return}
            events = decoded
        }
        snapshot = data
        savedRules = policy
        var unmatched = Set(events.keys).union(selection.keys)
        var list = [Source]()
        let defaults = UserDefaults.standard
        let since = enabledSince
        func append(_ name:String,_ bundle:String,_ keys:[String], service:Bool) {
            let info = keys.compactMap {events[$0]}
            func total(_ key:String)->Int {info.reduce(0){$0+($1[key] as? Int ?? 0)}}
            func last(_ key:String)->Date? {info.compactMap{$0[key] as? Date}.max()}
            let start = keys.compactMap{defaults.object(forKey:"selected."+$0) as? Date}.max() ?? .distantPast
            list.append(Source(id:bundle.isEmpty ? "source:"+keys[0] : bundle,name:name,bundle:bundle,keys:keys,service:service,
              enabled:keys.contains{selection[$0] == true},connections:total("connections"),checks:total("checked"),drops:total("drops"),
              seen:last("seen"),checked:last("lastCheck"),dropped:last("lastDrop"),since:max(start,since),places:Destination.merge(info.map(Destination.decode))))
            unmatched.subtract(keys)
        }
        var used = Set<String>()
        let known = ["com.apple.mobilesafari":"Safari 浏览器","com.apple.AppStore":"App Store","com.apple.mobilemail":"邮件","com.apple.weather":"天气","com.apple.Maps":"地图","com.apple.Music":"音乐","com.apple.findmy":"查找","com.apple.reminders":"提醒事项","com.apple.tips":"提示","com.apple.mobilenotes":"备忘录","com.apple.mobilecal":"日历","com.apple.mobileslideshow":"照片","com.apple.MobileSMS":"信息","com.apple.iBooks":"图书","com.apple.calculator":"计算器","com.xunlei.mvideo":"迅雷","com.xunlei.mbox":"迅雷盒子","com.quark.browser":"夸克"]
        let featured = ["com.apple.mobilesafari","com.apple.AppStore","com.apple.mobilemail","com.apple.weather","com.apple.Maps","com.apple.Music"]
        for app in catalog {
            guard let bundle = app["bundle"],let name = app["name"],!used.contains(bundle) else {continue}
            // Use exact identifiers only. A display name never defines a rule.
            let team = app["team"] ?? ""
            var keys = ["."+bundle,bundle]
            if !team.isEmpty {keys.append(team+"."+bundle)}
            if !keys.contains(where:unmatched.contains) && !featured.contains(bundle) && app["kind"] != "User" {continue}
            if name.isEmpty || name.hasPrefix("com.apple.") {continue}
            used.insert(bundle)
            append(known[bundle] ?? name,bundle,keys,service:false)
        }
        for key in unmatched.sorted() where unmatched.contains(key) {
            let plain = key.hasPrefix(".") ? String(key.dropFirst()) : key
            let fields = plain.split(separator:".",maxSplits:1)
            let bid = fields.count==2 && fields[0].count==10 && !key.hasPrefix(".") ? String(fields[1]) : plain
            if let name = known[bid],!used.contains(bid) {
                append(name,bid,[key],service:false)
                used.insert(bid)
            } else {
                let name: String
                if plain.hasPrefix("com.apple.") {name = String(plain.dropFirst(10))}
                else {name = plain}
                append(name,"",[key],service:true)
            }
        }
        entries = list.sorted { a,b in
            if a.enabled != b.enabled {return a.enabled}
            if a.service != b.service {return !a.service}
            if a.recommended != b.recommended {return a.recommended}
            if (a.seen != nil) != (b.seen != nil) {return a.seen != nil}
            return a.displayName.localizedStandardCompare(b.displayName) == .orderedAscending
        }
    }
}
