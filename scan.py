from scapy.all import sniff, IP, TCP
import json

PORT_SCAN_THRESHOLD = 5

def capture_packets():
    packets = sniff(count=200, filter="tcp and host 10.0.0.52")
    packet_data = []
    for packet in packets:
        if packet.haslayer(IP) and packet.haslayer(TCP):
            packet_information = {
                "src_ip": packet[IP].src,
                "src_port": packet[TCP].sport,
                "dst_ip": packet[IP].dst,
                "dst_port": packet[TCP].dport,
                "flags": str(packet[TCP].flags)
            }
            packet_data.append(packet_information)
    with open('packet_data.json', 'w') as f:
        for entry in packet_data:
            f.write(json.dumps(entry) + '\n')
    return packet_data


def analyze_packets():
    syn_set = set()
    port_map = {}   # rule 1: (scanner, target) -> set of dst_ports (SYN only)
    failed = {}     # rule 2: (scanner, target) -> count of refused connections

    with open('packet_data.json', 'r') as f:
        for line in f:
            packet_info = json.loads(line)
            scanner  = packet_info['src_ip']
            src_port = packet_info['src_port']
            target   = packet_info['dst_ip']
            dst_port = packet_info['dst_port']
            flags    = packet_info['flags']

            if flags == 'S':
                # rule 1: track distinct destination ports per (scanner, target) pair
                key = (scanner, target)
                if key not in port_map:
                    port_map[key] = set()
                port_map[key].add(dst_port)
                # rule 2: store the full 4-tuple for RST matching
                syn_set.add((scanner, src_port, target, dst_port))

            elif 'R' in flags:
                reversed_key = (target, dst_port, scanner, src_port)
                if reversed_key in syn_set:
                    syn_set.remove(reversed_key)
                    key = (target, scanner)
                    failed[key] = failed.get(key, 0) + 1

    return port_map, failed


def print_report(port_map, failed):
    print("=" * 50)
    print("SCAN DETECTED")
    print("=" * 50)
    hits = {k: ports for k, ports in port_map.items() if len(ports) > PORT_SCAN_THRESHOLD}
    if hits:
        for (scanner, target), ports in hits.items():
            print(f"  Scanner : {scanner}")
            print(f"  Target  : {target}")
            print(f"  Ports   : {len(ports)} distinct ports probed")
            print(f"  List    : {sorted(ports)}")
            print()
    else:
        print("  No port scans detected.\n")

    print("=" * 50)
    print("FAILED CONNECTIONS")
    print("=" * 50)
    if failed:
        for (scanner, target), count in failed.items():
            print(f"  Scanner : {scanner}")
            print(f"  Target  : {target}")
            print(f"  Count   : {count} failed connection(s)")
            print()
    else:
        print("  No failed connections detected.\n")


# capture_packets()
port_map, failed = analyze_packets()
print_report(port_map, failed)
