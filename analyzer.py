import re
import csv

LOG_FILE = "logs/sample.log"
TEXT_REPORT = "report.txt"
CSV_REPORT = "report.csv"

info_count = 0
warning_count = 0
error_count = 0

ip_counter = {}
failed_login_counter = {}

# Regex for IP addresses
ip_pattern = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

# Keywords indicating failed authentication
FAILED_KEYWORDS = [
    "Failed login",
    "Invalid password",
    "Unauthorized access"
]

with open(LOG_FILE, "r", encoding="utf-8") as log_file:
    for line in log_file:

        # Log level counting
        if "INFO" in line:
            info_count += 1
        elif "WARNING" in line:
            warning_count += 1
        elif "ERROR" in line:
            error_count += 1

        # Extract IPs
        ips = ip_pattern.findall(line)
        for ip in ips:
            ip_counter[ip] = ip_counter.get(ip, 0) + 1

            # Detect failed logins per IP
            for keyword in FAILED_KEYWORDS:
                if keyword in line:
                    failed_login_counter[ip] = failed_login_counter.get(ip, 0) + 1

# ---------------- TEXT REPORT ----------------
with open(TEXT_REPORT, "w", encoding="utf-8") as report:
    report.write("LOG ANALYSIS REPORT\n")
    report.write("===================\n\n")

    report.write(f"INFO logs    : {info_count}\n")
    report.write(f"WARNING logs : {warning_count}\n")
    report.write(f"ERROR logs   : {error_count}\n\n")

    report.write("BRUTE FORCE SUSPECT IPs:\n")

    brute_force_found = False
    for ip, count in failed_login_counter.items():
        if count >= 3:
            brute_force_found = True
            report.write(f"{ip} → {count} failed attempts\n")

    if not brute_force_found:
        report.write("No brute-force activity detected.\n")

# ---------------- CSV REPORT ----------------
with open(CSV_REPORT, "w", newline="", encoding="utf-8") as csvfile:
    writer = csv.writer(csvfile)
    writer.writerow(["IP Address", "Total Occurrences", "Failed Login Attempts", "Brute Force Suspected"])

    for ip in ip_counter:
        failed_count = failed_login_counter.get(ip, 0)
        brute_force = "YES" if failed_count >= 3 else "NO"

        writer.writerow([
            ip,
            ip_counter[ip],
            failed_count,
            brute_force
        ])

print("✅ Log analysis complete")
print("📄 Text report  → report.txt")
print("📊 CSV report   → report.csv")
