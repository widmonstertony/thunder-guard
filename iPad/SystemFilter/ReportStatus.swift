import Foundation

// Reading an enabled configuration does not establish that a provider ran.
// Report and check versions describe the reporting extension only.
struct ReportStatus:Equatable {
    let build:String
    let seen:Date
    static func latest(in events:[String:[String:Any]])->ReportStatus? {
        events.values.compactMap { event -> ReportStatus? in
            guard let t=event["seen"] as? Date,let v=event["reportBuild"] as? String else {return nil}
            return ReportStatus(build:v,seen:t)
        }.max{$0.seen<$1.seen}
    }
    static func confirms(_ events:[[String:Any]], build:String, since:Date)->Bool {
        !build.isEmpty && events.contains { event in
            guard let checked=event["lastCheck"] as? Date,
                  let reporter=event["checkBuild"] as? String else {return false}
            return reporter==build && checked>=since
        }
    }
}
