import argparse
import socket
import time
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

import requests


API_URL = "http://127.0.0.1:8000/ingest"

FLUSH_INTERVAL = 1.0
FLOW_TTL = 30.0
MAX_FLUSH = 200


def _hostname() -> str:
    try:
        return socket.gethostname()
    except Exception:
        return "unknown-host"


@dataclass
class FlowAgg:
    first_ts: float
    last_ts: float
    bytes_in: float = 0.0
    bytes_out: float = 0.0
    packets: float = 0.0
    proto: float = 0.0
    src_port: float = 0.0
    dst_port: float = 0.0
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    process: Optional[str] = None


FlowKey = Tuple[str, str, int, int, int]


def _extract_5tuple(packet) -> Optional[FlowKey]:
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment, _IPv6ExtHdr

    # Use the outer IP header, skipping encapsulated flows and noninitial fragments.
    ip = packet
    while not isinstance(ip, (IP, IPv6)) and ip.payload:
        ip = ip.payload
    if not isinstance(ip, (IP, IPv6)):
        return None

    if isinstance(ip, IP) and ip.frag:
        return None

    transport = ip.payload
    while isinstance(transport, _IPv6ExtHdr):
        if isinstance(transport, IPv6ExtHdrFragment) and transport.offset:
            return None
        transport = transport.payload
    if isinstance(transport, TCP):
        protocol = 6
    elif isinstance(transport, UDP):
        protocol = 17
    else:
        return None

    return (ip.src, ip.dst, transport.sport, transport.dport, protocol)


def _flush(
    flows: Dict[FlowKey, FlowAgg],
    session: requests.Session,
    agent_id: str,
    now: float,
) -> None:
    cutoff = now - FLOW_TTL
    stale_keys = [
        key for key, agg in flows.items()
        if agg.last_ts < cutoff
    ]

    for key in stale_keys:
        flows.pop(key, None)

    if not flows:
        return

    items = sorted(
        flows.items(),
        key=lambda kv: kv[1].last_ts,
        reverse=True,
    )[:MAX_FLUSH]

    sent = 0
    for _, agg in items:
        duration = max(0.001, agg.last_ts - agg.first_ts)

        payload = {
            "meta": {
                "agent_id": agent_id,
                "src_ip": agg.src_ip,
                "dst_ip": agg.dst_ip,
                "process": agg.process,
                "timestamp": now,
            },
            "features": {
                "bytes_in": agg.bytes_in,
                "bytes_out": agg.bytes_out,
                "packets": agg.packets,
                "duration": duration,
                "src_port": agg.src_port,
                "dst_port": agg.dst_port,
                "protocol": agg.proto,
            },
        }

        try:
            resp = session.post(
                API_URL,
                json=payload,
                timeout=0.75,
            )
            if resp.status_code == 200:
                sent += 1
        except Exception:
            continue

    print(
        f"[PCAP Agent] flushed={sent} "
        f"active_flows={len(flows)}"
    )


def run_capture(interface: str) -> None:
    from scapy.all import sniff

    agent_id = _hostname()
    flows: Dict[FlowKey, FlowAgg] = {}
    last_flush = time.monotonic()

    print(f"[PCAP Agent] agent_id={agent_id} interface={interface}")
    print(f"[PCAP Agent] capturing TCP/UDP metadata for {API_URL} (Ctrl+C to stop)")

    with requests.Session() as session:
        def record_packet(packet) -> None:
            nonlocal last_flush
            key = _extract_5tuple(packet)
            if key is None:
                return

            now = time.time()
            src_ip, dst_ip, src_port, dst_port, protocol = key
            agg = flows.get(key)
            if agg is None:
                agg = FlowAgg(
                    first_ts=now,
                    last_ts=now,
                    proto=float(protocol),
                    src_port=float(src_port),
                    dst_port=float(dst_port),
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                )
                flows[key] = agg

            agg.last_ts = now
            agg.packets += 1.0
            agg.bytes_out += float(packet.wirelen or len(packet))

            if time.monotonic() - last_flush >= FLUSH_INTERVAL:
                _flush(flows, session, agent_id, now)
                last_flush = time.monotonic()

        # Filter in Python so native Linux capture has no BPF compiler dependency.
        sniff(iface=interface, store=False, promisc=False, prn=record_packet)


def main() -> None:
    parser = argparse.ArgumentParser(description="Capture TCP/UDP flow metadata")
    options = parser.add_mutually_exclusive_group()
    options.add_argument("--list-interfaces", action="store_true")
    options.add_argument("--interface", help="Capture interface name")
    args = parser.parse_args()

    try:
        if not args.interface:
            from scapy.all import conf

            conf.ifaces.show()
            if args.list_interfaces:
                return
            args.interface = input("Capture interface name: ").strip()
            if not args.interface:
                return

        run_capture(args.interface)
    except (OSError, RuntimeError, ValueError) as exc:
        parser.exit(1, f"Capture failed: {exc}\n")


if __name__ == "__main__":
    main()
