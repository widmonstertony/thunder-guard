import Foundation
@main struct TestReportStatus {
    static func main(){
        let start=Date()
        let old=start.addingTimeInterval(-5)
        let recent=start.addingTimeInterval(1)
        var e:[String:Any]=["lastCheck":old,"seen":recent,"reportBuild":"21"]
        func verified()->Bool {ReportStatus.confirms([e],build:"21",since:start)}
        precondition(!verified())
        e["checkBuild"]="21"
        precondition(!verified())
        e["checkBuild"]="19"
        e["lastCheck"]=recent
        precondition(!verified())
        e["checkBuild"]="21"
        precondition(verified())
        precondition(!ReportStatus.confirms([],build:"21",since:start))
        precondition(ReportStatus.latest(in:["first":["seen":old,"reportBuild":"19"],"second":e])?.build=="21")
        print("PASS: no reports, stale checks, older extensions, matching new checks")
    }
}
