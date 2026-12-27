import AppKit

/// One identity per owner. A process PID can refer to a shared system service.
@MainActor
final class StoreAppIdentityResolver {
    struct Identity {
        let name: String
        var icon: NSImage?
    }

    private let defaults: UserDefaults
    private let lookup: (String) -> Identity?
    private static let namesKey = "watchedAppDisplayNames"
    private var picked: [String: String]
    private var resolved: [String: Identity] = [:]

    init(defaults: UserDefaults = .standard, lookup: ((String) -> Identity?)? = nil) {
        self.defaults = defaults
        self.lookup = lookup ?? { id in
            guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: id),
                  let bundle = Bundle(url: url), bundle.bundleIdentifier == id else { return nil }
            return Identity(name: Self.displayName(bundle, url: url),
                            icon: NSWorkspace.shared.icon(forFile: url.path))
        }
        picked = defaults.dictionary(forKey: Self.namesKey) as? [String: String] ?? [:]
    }

    static func displayName(_ bundle: Bundle, url: URL) -> String {
        for key in ["CFBundleDisplayName", "CFBundleName"] {
            if let name = bundle.object(forInfoDictionaryKey: key) as? String,
               !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return name }
        }
        return url.deletingPathExtension().lastPathComponent
    }

    func remember(_ name: String?, for id: String) {
        picked[id] = name
        defaults.set(picked, forKey: Self.namesKey)
        resolved[id] = nil
    }

    // Called once per feed update. Reuse installed-app lookups across all views
    // within the same snapshot, including offline watched and policy entries.
    func catalog(running: [MonitoredApp], processes: [NetworkProcess],
                 events: [BlockEvent]) -> [String: MonitoredApp] {
        resolved.removeAll(keepingCapacity: true)
        var result: [String: MonitoredApp] = [:]
        for app in running {
            guard let id = app.appID, app.id == "app:" + id else { continue }
            result[app.id] = MonitoredApp(id: app.id, name: picked[id] ?? app.name,
                                          appID: id, icon: app.icon)
        }
        for (key, members) in Dictionary(grouping: processes, by: \.groupID) {
            if result[key] == nil, let first = members.first {
                if let id = first.appID {
                    // Unknown (including older feeds) cannot establish a direct process.
                    let direct = members.filter { $0.isDelegated == false && !$0.name.isEmpty && $0.name != id }
                    let names = Set(direct.map(\.name))
                    result[key] = owner(id, fallback: names.count == 1 ? names.first : nil)
                } else {
                    result[key] = MonitoredApp(id: key, name: first.name)
                }
            }
            result[key]?.processes = members
        }
        for event in events where result[event.groupID] == nil {
            result[event.groupID] = event.appID.map { owner($0) }
                ?? MonitoredApp(id: event.groupID, name: event.process)
        }
        return result
    }

    func owner(_ id: String, fallback: String? = nil) -> MonitoredApp {
        if resolved[id] == nil {
            let installed = lookup(id)
            let name = picked[id] ?? installed?.name ?? fallback ?? id
            resolved[id] = Identity(name: name, icon: installed?.icon)
        }
        return MonitoredApp(id: "app:" + id, name: resolved[id]?.name ?? id,
                            appID: id, icon: resolved[id]?.icon)
    }
}
