import csv
import json
import statistics
from datetime import datetime


def load_traffic(filepath):
    valid_records = []
    skipped_rows = 0

    with open(filepath, mode="r", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        for row in reader:
            try:
                ts = datetime.strptime(row["timestamp"].strip(), "%Y-%m-%d %H:%M:%S")
                ip = row["src_ip"].strip()
                port = int(row["dst_port"])
                byte_size = int(row["bytes"])

                if not ip or port < 1 or port > 65535 or byte_size < 0:
                    skipped_rows += 1
                    continue

                valid_records.append({
                    "ts": ts,
                    "ip": ip,
                    "port": port,
                    "bytes": byte_size
                })
            except (ValueError, KeyError, AttributeError):
                skipped_rows += 1

    return valid_records, skipped_rows


def detect_exfiltration(records):
    byte_values = []
    for r in records:
        byte_values.append(r["bytes"])

    mean_val = statistics.mean(byte_values)
    stdev_val = statistics.stdev(byte_values) if len(byte_values) > 1 else 0.0
    # Dynamic threshold using Mean + 2 * Standard Deviation
    threshold = mean_val + (2 * stdev_val)

    anomalies = []
    for r in records:
        if r["bytes"] > threshold:
            anomalies.append({
                "src_ip": r["ip"],
                "timestamp": r["ts"].strftime("%Y-%m-%d %H:%M:%S"),
                "bytes": r["bytes"],
                "threshold_bytes": round(threshold, 2)
            })

    return round(mean_val, 2), round(stdev_val, 2), round(threshold, 2), anomalies


def detect_port_scans(records, window_sec=60, port_limit=10):
    # Group connection events by source IP
    ip_events = {}
    for r in records:
        ip = r["ip"]
        if ip not in ip_events:
            ip_events[ip] = []
        ip_events[ip].append((r["ts"], r["port"]))

    scanners = []
    for ip, events in ip_events.items():
        events.sort(key=lambda x: x[0])

        for i in range(len(events)):
            start_time = events[i][0]
            unique_ports = set()

            for j in range(i, len(events)):
                time_diff = (events[j][0] - start_time).total_seconds()
                if time_diff <= window_sec:
                    unique_ports.add(events[j][1])
                else:
                    break

            if len(unique_ports) > port_limit:
                scanners.append({
                    "src_ip": ip,
                    "window_start": start_time.strftime("%Y-%m-%d %H:%M:%S"),
                    "unique_ports_count": len(unique_ports),
                    "sample_ports": sorted(unique_ports)[:5]
                })
                break

    return scanners


def main():
    records, skipped = load_traffic("traffic.csv")
    if len(records) < 2:
        print("Not enough valid records to run analysis.")
        return

    mean_b, stdev_b, thresh_b, exfil_alerts = detect_exfiltration(records)
    scan_alerts = detect_port_scans(records)

    report = {
        "summary": {
            "valid_packets": len(records),
            "corrupted_rows_skipped": skipped,
            "mean_bytes": mean_b,
            "stdev_bytes": stdev_b,
            "dynamic_threshold_bytes": thresh_b
        },
        "data_exfiltration_alerts": exfil_alerts,
        "port_scan_alerts": scan_alerts
    }

    with open("anomaly_report.json", mode="w", encoding="utf-8") as out:
        json.dump(report, out, indent=4)

    print(f"Done. Exfiltration alerts: {len(exfil_alerts)}, Port scan alerts: {len(scan_alerts)}")
    print("Report saved to anomaly_report.json")


if __name__ == "__main__":
    main()