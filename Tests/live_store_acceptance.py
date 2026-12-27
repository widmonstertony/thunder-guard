"""Verify the Store edition using real TCP and its main window, with no log access.

Prepare the QA bundle using live_app_acceptance.py prepare DIR. Leave the
Store window on all apps / all blocks, newest rows visible. Run this script
with DIR allow and then DIR block. It never changes filter preferences.
"""

import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time

from live_app_acceptance import APP_ID, EXECUTABLE, paths
from live_p2p_acceptance import HERE, run_pair


def matches(event, row, start, end):
    port = row["remote_port"]
    if not port or not port.isdecimal() or not start <= event["timestamp"] <= end:
        return False
    text = event["text"]
    title = "已拦截 BT 上传" if row["direction"] == "upload" else "已拦截 BT 下载"
    endpoint = rf"(?<![\d.])(?:127\.0\.0\.1|\[::ffff:127\.0\.0\.1\]):{port}(?!\d)"
    return (EXECUTABLE in text and title in text and "BitTorrent 文件数据块" in text
            and re.search(endpoint, text) is not None)


def check(rows, rule, window, build, start, end):
    # A stale list after a disconnect must never count as a live snapshot.
    fresh = window["build"] == build and end <= window["snapshot"] <= time.time()
    for row in rows:
        upload = row["direction"] == "upload"
        statuses = row["statuses"]
        common = row["metadata"] and bool(row["remote_port"])
        if rule == "block":
            sender, receiver = ("client", "seed") if upload else ("seed", "client")
            wire = (not row["file_received"] and statuses[sender] in (68, 69)
                    and statuses[receiver] == 70 and "no file bytes" in row["peer_result"])
            ui = any(matches(event, row, start, end) for event in window["rows"])
        else:
            wire = row["file_received"] and statuses == {"client": 0, "seed": 0}
            ui = not any(start <= event["timestamp"] <= end for event in window["rows"])
        row["transport_passed"] = common and wire
        row["ui_passed"] = fresh and ui
        row["passed"] = row["transport_passed"] and row["ui_passed"]
    return fresh


def verify(root, rule, url, build, reader):
    def read():
        return json.loads(subprocess.check_output([reader, build], timeout=10))

    _, target, control = paths(root)
    read()  # Check the running build and Accessibility before generating traffic.
    https = subprocess.run([target, "--https", url], text=True, capture_output=True, timeout=20)
    start = time.time()
    rows = [run_pair(control, target, connection, direction)
            for connection in ("outbound", "inbound") for direction in ("upload", "download")]
    end = time.time()
    deadline = time.monotonic() + 10
    while True:
        fresh = check(rows, rule, read(), build, start, end)
        if all(row["ui_passed"] for row in rows) or time.monotonic() >= deadline:
            break
        time.sleep(0.5)
    result = {"app": APP_ID, "store_build": build, "rule": rule, "fresh_snapshot": fresh,
              "https_passed": https.returncode == 0, "peer_tests": rows}
    print(json.dumps(result, indent=2))
    return 0 if result["https_passed"] and all(row["passed"] for row in rows) else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("rule", choices=["allow", "block"])
    parser.add_argument("--build", default="37")
    parser.add_argument("--url", default="https://example.com/")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        reader = Path(temp) / "store-window"
        subprocess.run(["swiftc", HERE / "fixtures/store_window.swift", "-o", reader], check=True)
        raise SystemExit(verify(args.directory.resolve(), args.rule, args.url, args.build, reader))
