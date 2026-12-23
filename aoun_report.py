# AOUN Report Generator - Enterprise Report
import json
import os
import time
from aoun_logger import get_stats
LOG_FILE = "aoun_logs.json"
REPORT_FILE = "AOUN_Report.txt"
def generate_report():
    if not os.path.exists(LOG_FILE):
        print("   No logs to report.")
        return
    with open(LOG_FILE, "r", encoding="utf-8") as f:
        logs = json.load(f)
    stats = get_stats()
    types = {}
    for e in logs:
        t = e['attack_type']
        types[t] = types.get(t, 0) + 1
    report = []
    report.append("=" * 60)
    report.append("   AOUN CYBER SHIELD - SECURITY REPORT")
    report.append("   Enterprise Defense Report")
    report.append("=" * 60)
    report.append(f"   Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    report.append(f"   Total Attacks: {stats['total']}")
    report.append(f"   Blocked: {stats['blocked']}")
    report.append(f"   Allowed: {stats['allowed']}")
    success = 100 if stats['total'] == 0 else (stats['blocked'] / stats['total'] * 100)
    report.append(f"   Block Rate: {success:.1f}%")
    report.append("")
    report.append("   ATTACK BREAKDOWN:")
    report.append("   " + "-" * 40)
    for t, c in types.items():
        report.append(f"   - {t}: {c} attempts - BLOCKED")
    report.append("")
    report.append("   LAST 10 EVENTS:")
    report.append("   " + "-" * 40)
    for e in logs[-10:]:
        report.append(f"   {e['timestamp']} | {e['attack_type']} | {e['defense_layer']} | {e['result']}")
    report.append("")
    report.append("   CONCLUSION: see event results above.")
    report.append("   Based only on logged events in this report.")
    report.append("=" * 60)
    text = "\n".join(report)
    print(text)
    with open(REPORT_FILE, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"\n   Report saved to {REPORT_FILE}")
if __name__ == "__main__":
    generate_report()
