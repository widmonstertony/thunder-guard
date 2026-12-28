import Foundation
@main struct TestSelectionRequest {
    static func main() {
        let request = SelectionRequest(id: "a", keys: ["a", "Team.a"])
        for enabled in [true,false] {
            for sockets in [true,false] {
                for saved in [true,false] {
                    let result = request.resolve(enabled:enabled,sockets:sockets,saved:saved,current:["Team.a","a"])
                    precondition(result == ((enabled && sockets && saved) ? .apply : .unavailable))
                }
            }
        }
        for changed: [String]? in [nil, [], ["a"], ["a","Other.a"], ["a","Team.a","b"]] {
            precondition(request.resolve(enabled:true,sockets:true,saved:true,current:changed) == .changed)
        }
        print("PASS: first selection, denied or stale configuration, missing socket filtering, changed identity")
    }
}
