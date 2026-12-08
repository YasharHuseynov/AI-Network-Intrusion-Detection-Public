
import os
from collections import Counter, defaultdict

import pandas as pd

from scapy.all import (
    PcapReader,
    IP,
    IPv6,
    TCP,
    UDP,
    ICMP
)


def analyze_pcap(file_path, max_packets=500000):

    protocol_counts = Counter()
    source_counts = Counter()
    destination_counts = Counter()

    source_ports = defaultdict(set)

    flows = {}

    packet_records = []

    total_bytes = 0
    total_packets = 0

    syn_only_count = 0
    icmp_count = 0
    udp_count = 0

    first_timestamp = None
    last_timestamp = None

    # ======================================
    # READ PCAP
    # ======================================

    try:

        reader = PcapReader(file_path)

        try:

            for packet in reader:

                if total_packets >= max_packets:
                    break

                if not packet.haslayer(IP) and not packet.haslayer(IPv6):
                    continue

                total_packets += 1

                timestamp = float(packet.time)

                if first_timestamp is None:
                    first_timestamp = timestamp

                last_timestamp = timestamp

                packet_size = len(packet)

                total_bytes += packet_size

                # ==================================
                # IP INFORMATION
                # ==================================

                if packet.haslayer(IP):

                    src = packet[IP].src
                    dst = packet[IP].dst

                else:

                    src = packet[IPv6].src
                    dst = packet[IPv6].dst

                source_counts[src] += 1
                destination_counts[dst] += 1

                # ==================================
                # PROTOCOL INFORMATION
                # ==================================

                sport = 0
                dport = 0
                protocol = "Other"
                flags = ""

                if packet.haslayer(TCP):

                    protocol = "TCP"

                    sport = int(packet[TCP].sport)
                    dport = int(packet[TCP].dport)

                    flags = str(packet[TCP].flags)

                    source_ports[src].add(dport)

                    # SYN without ACK
                    flag_value = int(packet[TCP].flags)

                    if (
                        flag_value & 0x02
                        and not flag_value & 0x10
                    ):
                        syn_only_count += 1

                elif packet.haslayer(UDP):

                    protocol = "UDP"

                    sport = int(packet[UDP].sport)
                    dport = int(packet[UDP].dport)

                    source_ports[src].add(dport)

                    udp_count += 1

                elif packet.haslayer(ICMP):

                    protocol = "ICMP"

                    icmp_count += 1

                protocol_counts[protocol] += 1

                # ==================================
                # FLOW AGGREGATION
                # ==================================

                flow_key = (
                    src,
                    dst,
                    sport,
                    dport,
                    protocol
                )

                if flow_key not in flows:

                    flows[flow_key] = {
                        "Source IP": src,
                        "Destination IP": dst,
                        "Source Port": sport,
                        "Destination Port": dport,
                        "Protocol": protocol,
                        "Packets": 0,
                        "Bytes": 0,
                        "First Seen": timestamp,
                        "Last Seen": timestamp,
                        "TCP Flags": set()
                    }

                flow = flows[flow_key]

                flow["Packets"] += 1
                flow["Bytes"] += packet_size

                flow["Last Seen"] = timestamp

                if flags:
                    flow["TCP Flags"].add(flags)

                # ==================================
                # PACKET TIMELINE
                # ==================================

                packet_records.append({
                    "Timestamp": pd.to_datetime(
                        timestamp,
                        unit="s",
                        utc=True
                    ),
                    "Source IP": src,
                    "Destination IP": dst,
                    "Protocol": protocol,
                    "Packet Size": packet_size,
                    "Source Port": sport,
                    "Destination Port": dport
                })

        finally:
            reader.close()

    except Exception as error:

        raise RuntimeError(
            f"PCAP processing failed: {error}"
        )

    # ======================================
    # CREATE DATAFRAMES
    # ======================================

    flow_records = []

    for flow in flows.values():

        record = flow.copy()

        record["Duration"] = (
            record["Last Seen"] - record["First Seen"]
        )

        record["TCP Flags"] = ", ".join(
            sorted(record["TCP Flags"])
        )

        flow_records.append(record)

    flow_df = pd.DataFrame(flow_records)

    packet_df = pd.DataFrame(packet_records)

    # ======================================
    # SUSPICIOUS ACTIVITY INDICATORS
    # ======================================

    alerts = []

    for src, ports in source_ports.items():

        if len(ports) >= 20:

            alerts.append({
                "Source IP": src,
                "Indicator": "Multiple destination ports",
                "Details": f"{len(ports)} unique ports observed",
                "Severity": "Medium"
            })

    if syn_only_count >= 100:

        alerts.append({
            "Source IP": "Multiple / Unknown",
            "Indicator": "High SYN-only packet count",
            "Details": f"{syn_only_count} SYN-only packets",
            "Severity": "High"
        })

    if icmp_count >= 100:

        alerts.append({
            "Source IP": "Multiple / Unknown",
            "Indicator": "High ICMP packet count",
            "Details": f"{icmp_count} ICMP packets",
            "Severity": "Medium"
        })

    if udp_count >= 1000:

        alerts.append({
            "Source IP": "Multiple / Unknown",
            "Indicator": "High UDP packet count",
            "Details": f"{udp_count} UDP packets",
            "Severity": "Medium"
        })

    alert_df = pd.DataFrame(alerts)

    # ======================================
    # SUMMARY
    # ======================================

    duration = 0

    if first_timestamp is not None:
        duration = last_timestamp - first_timestamp

    summary = {
        "Total Packets": total_packets,
        "Total Bytes": total_bytes,
        "Unique Source IPs": len(source_counts),
        "Unique Destination IPs": len(destination_counts),
        "Unique Flows": len(flows),
        "TCP Packets": protocol_counts["TCP"],
        "UDP Packets": protocol_counts["UDP"],
        "ICMP Packets": protocol_counts["ICMP"],
        "SYN-only Packets": syn_only_count,
        "Duration Seconds": duration,
        "Truncated": total_packets >= max_packets
    }

    top_sources = pd.DataFrame(
        source_counts.most_common(10),
        columns=["Source IP", "Packets"]
    )

    top_destinations = pd.DataFrame(
        destination_counts.most_common(10),
        columns=["Destination IP", "Packets"]
    )

    protocol_df = pd.DataFrame(
        protocol_counts.items(),
        columns=["Protocol", "Packets"]
    )

    return {
        "summary": summary,
        "flows": flow_df,
        "packets": packet_df,
        "alerts": alert_df,
        "top_sources": top_sources,
        "top_destinations": top_destinations,
        "protocols": protocol_df
    }
