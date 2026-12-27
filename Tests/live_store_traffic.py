"""Measure the probe's loopback traffic. Compare the result separately with the Store dashboard."""
import argparse
import json
from pathlib import Path
import socket
import subprocess
import time

from live_app_acceptance import paths, APP_ID


def transfer(server, probe, *, paced=False, wait_for_client=False):
    port = server.getsockname()[1]
    with subprocess.Popen([probe, "--sample", str(port)]) as child:
        conn, address = server.accept()
        with conn:
            conn.settimeout(5)
            if address[0] != "127.0.0.1" or conn.recv(16384, socket.MSG_WAITALL) != bytes(16384):
                raise RuntimeError(f"Invalid upload on port {port}")
            if paced:
                # Keep this socket open across two dashboard polls, within the probe's 6 s alarm.
                print(f"Active TCP   127.0.0.1:{port}   four 16 KiB chunks", flush=True)
                for i in range(4):
                    if i:
                        time.sleep(1.4)
                    conn.sendall(bytes([42]) * 16384)
            else:
                conn.sendall(bytes([42]) * 65536)
            # No acknowledgement bytes or sleeps. Success means the same
            # signed client has received and checked the entire response.
            if wait_for_client and child.wait(timeout=6) != 0:
                raise RuntimeError(f"Probe failed before server close on port {port}")
        if not wait_for_client and child.wait(timeout=6) != 0:
            raise RuntimeError(f"Probe failed on port {port}")


def burst(root, count, mixed=False, compare_close=False):
    bundle, probe, _ = paths(root)
    subprocess.run(["codesign", "--verify", "--strict", bundle], check=True)
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.settimeout(5)
        server.listen(1)
        port = server.getsockname()[1]
        print(f"TonTon Peer QA   127.0.0.1:{port}   {count} transfers", flush=True)
        start = time.monotonic()
        for i in range(count):
            wait = compare_close and i % 2 == 0
            if compare_close:
                print(f"Transfer {i + 1}: {'wait for client' if wait else 'immediate close'}", flush=True)
            transfer(server, probe, wait_for_client=wait)
            if i + 1 < count:
                time.sleep(max(0, start + (i + 1) * 0.25 - time.monotonic()))
        result = dict(app=APP_ID, port=port, completed=count, received=count * 65536,
                      sent=count * 16384, dashboard_verified=False)
        if mixed:
            # A separate port makes the active row distinguishable from all closed rows.
            with socket.socket() as active:
                active.bind(("127.0.0.1", 0))
                active.settimeout(5)
                active.listen(1)
                transfer(active, probe, paced=True)
                result["additional_flow"] = dict(port=active.getsockname()[1], received=65536, sent=16384)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--count", type=int, choices=[4, 24, 96], default=24)
    mode.add_argument("--compare-close", action="store_true", help="Two pairs, wait for client then immediate close")
    mode.add_argument("--mixed", action="store_true", help="Follow 24 short flows with one paced TCP flow")
    args = parser.parse_args()
    print(json.dumps(burst(args.directory.resolve(), 4 if args.compare_close else args.count, args.mixed, args.compare_close)))
