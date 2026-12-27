// Read only the running Store app's main window. Never request permission,
// change focus, or export text from other apps' block rows.
import AppKit
import ApplicationServices

func stop(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(2)
}

func attribute<T>(_ element: AXUIElement, _ key: String) -> T? {
    var value: CFTypeRef?
    guard AXUIElementCopyAttributeValue(element, key as CFString, &value) == .success else { return nil }
    return value as? T
}

func children(_ element: AXUIElement) -> [AXUIElement] {
    attribute(element, kAXChildrenAttribute) ?? []
}

func labels(_ element: AXUIElement) -> [String] {
    let text: [String] = [kAXTitleAttribute, kAXDescriptionAttribute, kAXValueAttribute].compactMap {
        attribute(element, $0)
    }
    return text + children(element).flatMap(labels)
}

let apps = NSRunningApplication.runningApplications(withBundleIdentifier: "org.thunderguard.firewall.store")
guard apps.count == 1, let app = apps.first, let url = app.bundleURL,
      let build = Bundle(url: url)?.infoDictionary?["CFBundleVersion"] as? String,
      CommandLine.arguments.count == 2, build == CommandLine.arguments[1] else {
    stop("Open exactly one Store app with the requested build.")
}
guard AXIsProcessTrusted() else { stop("Accessibility permission required for the test runner.") }
let target = AXUIElementCreateApplication(app.processIdentifier)
let windows: [AXUIElement] = attribute(target, kAXWindowsAttribute) ?? []
guard let window: AXUIElement = attribute(target, kAXMainWindowAttribute) ?? (windows.count == 1 ? windows.first : nil) else {
    stop("Open the main Store window on the blocks tab.")
}

var snapshot: Double = 0
var rows: [[String: Any]] = []
let connected = "store.feed.connected."
let probe = "store.block.org.thunderguard.qa.peer-app."
func visit(_ element: AXUIElement) {
    let key: String = attribute(element, kAXIdentifierAttribute) ?? ""
    if key.hasPrefix(connected) {
        snapshot = Double(key.dropFirst(connected.count)) ?? 0
    } else if key.hasPrefix(probe), let at = Double(key.dropFirst(probe.count)) {
        rows.append(["timestamp": at, "text": labels(element).joined(separator: " ")])
    } else if !key.hasPrefix("store.block.") {
        children(element).forEach(visit)
    }
}
visit(window)
let result: [String: Any] = ["snapshot": snapshot, "rows": rows, "build": build]
FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: result))
