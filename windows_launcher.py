"""Launch the bundled local dashboard and its Windows flow collector."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
from threading import Event, Thread
import webbrowser

import uvicorn


def main() -> None:
    parser = argparse.ArgumentParser(description="AegisNet local monitor")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--server-only", action="store_true")
    mode.add_argument("--flow-agent", action="store_true", help=argparse.SUPPRESS)
    mode.add_argument("--packet-capture", action="store_true")
    args, capture_args = parser.parse_known_args()
    if capture_args and not args.packet_capture:
        parser.error("unexpected arguments: " + " ".join(capture_args))

    if args.flow_agent:
        from flow_agent import collect_and_send

        collect_and_send()
        return

    if args.packet_capture:
        from pcap_agent import main as capture_main

        sys.argv[1:] = capture_args
        capture_main()
        return

    # The existing service resolves templates, static assets and its model
    # relative to the working directory.
    os.chdir(Path(__file__).resolve().parent)
    from inference_service import app

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=8000))
    if args.server_only:
        server.run()
        return

    stopped = Event()

    def start_collector() -> None:
        while not server.started:
            if stopped.wait(0.1):
                return

        command = [sys.executable]
        if not getattr(sys, "frozen", False):
            command.append(str(Path(__file__).resolve()))
        command.append("--flow-agent")
        with subprocess.Popen(command) as agent:
            try:
                webbrowser.open("http://127.0.0.1:8000/dashboard")
                while agent.poll() is None and not stopped.wait(0.2):
                    pass
            finally:
                if agent.poll() is None:
                    agent.terminate()

    collector = Thread(target=start_collector)
    collector.start()
    try:
        server.run()
    finally:
        stopped.set()
        collector.join()


if __name__ == "__main__":
    main()
