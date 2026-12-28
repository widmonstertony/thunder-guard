import Foundation

// Authorization may present system UI, reload the app catalog, or fail.
// Do not associate a later grant with a stale selection or a different app.
struct SelectionRequest {
    let id: String
    let keys: Set<String>
    enum Decision: Equatable { case apply, unavailable, changed }
    func resolve(enabled: Bool, sockets: Bool, saved: Bool, current: [String]?) -> Decision {
        guard enabled && sockets && saved else { return .unavailable }
        guard !id.isEmpty, !keys.isEmpty, !keys.contains(""),
              let current, Set(current) == keys else { return .changed }
        return .apply
    }
}
