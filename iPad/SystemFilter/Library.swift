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
    let up: Int
    let down: Int
    let seen: Date?
    let checked: Date?
    let dropped: Date?
    let since: Date
    let places:[Destination]
    let confirmed: Bool
    var searchable: String {
        let plain = ([name, bundle] + keys).joined(separator: " ")
        #if PG_ROOTLESS
        guard name.unicodeScalars.contains(where: { $0.value > 127 }),
              let latin=name.applyingTransform(.toLatin,reverse:false) else {return plain}
        let words=latin.folding(options:.diacriticInsensitive,locale:Locale(identifier:"zh_CN")).split(separator:" ")
        return plain+" "+words.joined()+" "+String(words.compactMap(\.first))
        #else
        return plain
        #endif
    }
    var displayName: String {
        if let first = name.range(of: "-55554944") {return String(name[..<first.lowerBound])}
        return name
    }
    var recommended: Bool { ["com.xunlei.mvideo","com.xunlei.mbox","com.quark.browser"].contains(bundle) }
}

@MainActor final class GuardModel: ObservableObject {
    @Published var entries: [Source] = []
    @Published private(set) var lastReport:ReportStatus?
    let build=Bundle.main.object(forInfoDictionaryKey:"CFBundleVersion") as? String ?? ""
    private let opened=Date()
    var confirmedCount:Int {operational ? active.filter(\.confirmed).count : 0}
    @Published var power = false
    @Published var loaded = false
    @Published var busy = false
    @Published var problem: String?
    @Published private(set) var saveFailure: String?
    private var failedPower: Bool?
    private var expectedPower: Bool?
    private var requestedAt: Date?
    private var pendingApp: SelectionRequest?
    @Published private(set) var socketFilter = false
    var canSelect: Bool {loaded && !busy && (!power || socketFilter)}
    private var needsReload = false
    @Published var message: String?
    private var catalog: [[String:String]] = []
    private var snapshot: Data?
    private var savedRules: Data?
    #if PG_ROOTLESS
    private let group:URL?=URL(fileURLWithPath:"/var/jb/var/lib/tonton-p2pguard")
    #else
    private let group = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier:"group.org.thunderguard.ipad.system")
    private let manager = NEFilterManager.shared()
    #endif
    private var enabledSince: Date { UserDefaults.standard.object(forKey:"filter.since") as? Date ?? .distantPast }
    #if PG_ROOTLESS
    private var rulesURL:URL? { group?.appendingPathComponent("request/Rules.plist") }
    private func syncState(_ rules:[String:Bool]){
        guard let group, let state=NSDictionary(contentsOf:group.appendingPathComponent("State.plist")),
              let date=state["date"] as? Date,abs(date.timeIntervalSinceNow)<7,
              state["version"] as? String == build,let ack=state["rules"] as? [String:Bool] else {
            loaded=false;socketFilter=false;busy=false;problem="未收到当前后台服务的确认";return
        }
        let issue=state["problem"] as? String ?? ""
        loaded=issue.isEmpty;problem=loaded ? nil:issue
        busy=loaded && rules != ack
        socketFilter=loaded && !busy
        power=loaded && ack["_enabled"]==true
    }
    #else
    private var rulesURL: URL? { group?.appendingPathComponent("Rules.plist") }
    #endif
    private var eventsURL: URL? { group?.appendingPathComponent("Events.plist") }
    var active: [Source] { entries.filter { $0.enabled } }
    var operational: Bool { power && socketFilter && loaded && !busy }
    var state: String {
        if busy {return "正在确认"}
        if !loaded {return "过滤不可用"}
        if !power {return saveFailure == nil ? "过滤已关闭":"未能启用"}
        if !socketFilter {return "未启用连接过滤"}
        return active.isEmpty ? "未选择 App" : "已选 \(active.count) 个"
    }
    #if PG_ROOTLESS
    func load(){
        catalog=PGApplicationCatalog().filter{$0["kind"]=="User" && !($0["bundle"] ?? "").hasPrefix("com.apple.")}
        #if PG_DIRECT_QA
        catalog.insert(["name":"护栏测试客户端","bundle":"org.thunderguard.qa.direct","kind":"User"],at:0)
        #endif
        refresh(force:true)
    }
    func enableAndSelect(_ app:Source){save(app.id,true,true)}
    func powerChange(_ desired:Bool){save(nil,false,desired)}
    func set(_ id:String,_ desired:Bool){save(id,desired,power)}
    private func save(_ id:String?,_ desired:Bool,_ enabled:Bool){
        guard loaded && !busy,let url=rulesURL else {return}
        do{
            var cfg=try rules(url)
            if let id {
                guard catalog.contains(where:{$0["bundle"]==id}) else {return}
                cfg[id]=desired ? true:nil
                if desired { UserDefaults.standard.set(Date(),forKey:"selected."+id) }
            }
            guard cfg.keys.filter({$0 != "_enabled"}).count<=64 else {message="最多选择 64 个应用";return}
            cfg["_enabled"]=enabled
            if enabled && !power {UserDefaults.standard.set(Date(),forKey:"filter.since")}
            try PropertyListEncoder().encode(cfg).write(to:url,options:.atomic)
        }catch{message="无法保存规则 "+error.localizedDescription}
        refresh(force:true)
    }
    #else
    func load() {
        if busy {needsReload=true;return}
        needsReload=false
        busy = true
        manager.loadFromPreferences { [weak self] error in
            DispatchQueue.main.async {
                guard let self else {return}
                self.busy = false
                self.loaded = error == nil && self.group != nil
                self.power = self.loaded && self.manager.isEnabled
                self.problem = error?.localizedDescription ?? (self.group == nil ? "无法打开共享规则目录" : nil)
                self.socketFilter = self.loaded && self.manager.providerConfiguration?.filterSockets == true
                let app = self.pendingApp
                let saved = self.expectedPower == true
                self.pendingApp = nil
                if let desired=self.expectedPower, self.loaded {
                    if desired != self.power {
                        self.saveFailure = desired ? "系统未启用过滤。请检查内容过滤权限，当前没有拦截。":"系统仍启用过滤，请在系统设置中核实。"
                    } else {
                        self.saveFailure=nil
                        if desired, let stamp=self.requestedAt {
                            UserDefaults.standard.set(stamp,forKey:"filter.since")
                        }
                    }
                    self.expectedPower=nil
                    self.requestedAt=nil
                }
                if self.loaded && self.failedPower == self.power {
                    self.failedPower=nil
                    self.saveFailure=nil
                }
                self.refresh(force:true)
                if let app {
                    let keys = self.entries.first { $0.id == app.id }?.keys
                    switch app.resolve(enabled:self.operational,sockets:self.socketFilter,saved:saved,current:keys) {
                    case .apply: self.set(app.id,true)
                    case .unavailable:
                        self.message = self.saveFailure ?? self.problem ?? "系统没有确认连接过滤，未添加本次规则。"
                    case .changed: self.message = "应用标识已变化。请重新选择要过滤的应用。"
                    }
                }
                if self.needsReload {self.load()}
            }
        }
        catalog = PGApplicationCatalog()
        refresh(force:true)
    }
    func enableAndSelect(_ app:Source) {
        guard canSelect, !power, !app.enabled, pendingApp == nil else {return}
        pendingApp = SelectionRequest(id:app.id,keys:Set(app.keys))
        powerChange(true)
    }
    func powerChange(_ desired:Bool) {
        guard loaded && !busy && desired != power else {return}
        busy = true
        saveFailure=nil
        failedPower=nil
        expectedPower=nil
        requestedAt=nil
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
                if let error {
                    self.manager.isEnabled=self.power
                    self.failedPower=desired
                    let failure=error as NSError
                    let action=desired ? "无法开启过滤":"无法关闭过滤"
                    let reason:String
                    if failure.domain=="NEFilterErrorDomain" && failure.code==5 {
                        reason="iOS 拒绝保存网络过滤配置。设备管理状态或签名权限可能不符合系统要求。"
                    } else {
                        reason=failure.localizedDescription
                    }
                    self.saveFailure="\(action)。\(reason)\n\(failure.domain) · \(failure.code)"
                } else {
                    self.expectedPower=desired
                    self.requestedAt=requested
                }
                self.load()
            }
        }
    }
    #endif
    private func rules(_ url:URL) throws -> [String:Bool] {
        guard FileManager.default.fileExists(atPath:url.path) else {return [:]}
        return try PropertyListDecoder().decode([String:Bool].self,from:Data(contentsOf:url))
    }
    #if !PG_ROOTLESS
    func set(_ id:String,_ desired:Bool) {
        guard loaded && !busy && (!desired || operational),let url = rulesURL,let item = entries.first(where:{$0.id == id}) else {return}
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
    #endif
    func refresh(force:Bool = false) {
        guard let rulesURL, let eventsURL else {return}
        let data = try? Data(contentsOf:eventsURL)
        let policy = try? Data(contentsOf:rulesURL)
        guard var selection = try? rules(rulesURL) else {
            problem = "暂时无法读取 App 规则，请重新载入。"
            loaded = false
            return
        }
        #if PG_ROOTLESS
        syncState(selection)
        selection.removeValue(forKey:"_enabled")
        #endif
        if !force && data == snapshot && policy == savedRules {return}
        typealias Event = [String:Any]
        var events = [String:Event]()
        if let data {
            guard let decoded = (try? PropertyListSerialization.propertyList(from:data,format:nil)) as? [String:Event] else {return}
            events = decoded
        }
        lastReport=ReportStatus.latest(in:events)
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
              enabled:keys.contains{selection[$0] == true},connections:total("connections"),checks:total("checked"),drops:total("drops"),up:total("up"),down:total("down"),
              seen:last("seen"),checked:last("lastCheck"),dropped:last("lastDrop"),since:max(start,since),places:Destination.merge(info.map(Destination.decode)),
              confirmed:ReportStatus.confirms(info,build:build,since:max(opened,start,since))))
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
