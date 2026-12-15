from collections import defaultdict
from datetime import datetime

from scapy.all import sniff, IP, TCP


# ---------------- PACKET CAPTURE ---------------- #

def capture_traffic(packet_count=100, capture_time=15):
    print("\nStarting packet capture...")
    print("Capture will stop after", packet_count, "packets or", capture_time, "seconds.")

    try:
        packets = sniff(count=packet_count, timeout=capture_time, store=True)
        print("Packet capture completed.")
        return packets
    except PermissionError:
        print("Permission denied. Run the terminal as Administrator or root.")
        return []
    except Exception as error:
        print("Could not capture packets:", error)
        return []


# ---------------- TRAFFIC ANALYSIS ---------------- #

def analyze_traffic(packets):
    source_ips = []
    destination_ips = []

    for packet in packets:
        if packet.haslayer(IP):
            source_ips.append(packet[IP].src)
            destination_ips.append(packet[IP].dst)

    return source_ips, destination_ips


# ---------------- ANOMALY DETECTION ---------------- #

def detect_anomalies(packets):
    packet_count_by_ip = defaultdict(int)
    scanned_ports = defaultdict(set)
    anomalies = []

    for packet in packets:
        if packet.haslayer(IP):
            src_ip = packet[IP].src
            packet_count_by_ip[src_ip] += 1

            # Check for TCP SYN packets, which can be used for port scanning.
            if packet.haslayer(TCP):
                tcp_layer = packet[TCP]

                if tcp_layer.flags & 0x02 and not tcp_layer.flags & 0x10:
                    scanned_ports[src_ip].add(tcp_layer.dport)

    # Rule 1: A source IP trying many different ports may be scanning.
    for ip, ports in scanned_ports.items():
        if len(ports) >= 10:
            anomalies.append(
                "Possible port scan from " + ip
                + " (" + str(len(ports)) + " different ports)"
            )

    # Rule 2: A very high number of packets from one IP may be unusual.
    for ip, count in packet_count_by_ip.items():
        if count >= 40:
            anomalies.append(
                "High traffic from " + ip
                + " (" + str(count) + " packets)"
            )

    return anomalies


# ---------------- SAVE ALERTS ---------------- #

def save_alerts(anomalies):
    if not anomalies:
        return

    with open("logs/alerts.txt", "a", encoding="utf-8") as file:
        file.write("\nAlert time: " + str(datetime.now()) + "\n")

        for alert in anomalies:
            file.write(alert + "\n")


# ---------------- DISPLAY RESULTS ---------------- #

def show_results(packets, source_ips, destination_ips, anomalies):
    print("\n---------- TRAFFIC SUMMARY ----------")
    print("Total packets captured:", len(packets))
    print("IP packets analysed:", len(source_ips))
    print("Different source IPs:", len(set(source_ips)))
    print("Different destination IPs:", len(set(destination_ips)))

    print("\n---------- INTRUSION ALERTS ----------")

    if anomalies:
        for alert in anomalies:
            print("WARNING:", alert)

        save_alerts(anomalies)
        print("\nAlerts saved in logs/alerts.txt")
    else:
        print("No suspicious activity detected by the current rules.")


# ---------------- MAIN FUNCTION ---------------- #

def main():
    packets = capture_traffic(packet_count=100, capture_time=15)

    if not packets:
        print("No packets were captured.")
        return

    source_ips, destination_ips = analyze_traffic(packets)
    anomalies = detect_anomalies(packets)

    show_results(packets, source_ips, destination_ips, anomalies)


if __name__ == "__main__":
    main()
