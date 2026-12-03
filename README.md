# PyNetAnomaly — Statistical Network Traffic & Anomaly Analyzer

A lightweight command-line network security tool written using only the Python Standard Library (`csv`, `json`, `statistics`, `datetime`). It parses exported network flow logs, filters corrupted records, and detects potential data exfiltration and port scanning activity.

## Key Features
- **Data Cleaning & Validation:** Parses CSV traffic logs and skips malformed entries (invalid ports, negative byte sizes, or broken timestamps) without interrupting execution.
- **Statistical Data Exfiltration Detection:** Calculates the mean ($\mu$) and standard deviation ($\sigma$) of packet sizes across the network and flags traffic exceeding a dynamic threshold ($\mu + 2\sigma$).
- **Sliding-Window Port Scan Detection:** Groups connection events by source IP and detects hosts probing more than 10 unique destination ports within a 60-second window.
- **Structured Audit Reporting:** Exports summary statistics and security alerts into `anomaly_report.json`.

## Project Structure
- `pynet_anomaly.py` — Main analysis script
- `traffic.csv` — Sample network traffic dataset for testing
- `anomaly_report.json` — Sample generated security audit output

## How to Run
```bash
python3 pynet_anomaly.py
```
