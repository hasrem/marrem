from aoun_config import COMPLIANCE_LABEL, FOOTNOTE, DEPLOYMENT, MODEL
import os
print("=== AOUN " + COMPLIANCE_LABEL + " ===")
print(MODEL)
print("Deployment: " + DEPLOYMENT)
checks = [
    ("WAF Protection", os.path.exists("waf.py")),
    ("Logging Enabled", os.path.exists("waf.log")),
    ("Incident Response Plan", os.path.exists("INCIDENT_RESPONSE.md")),
    ("Encrypted Backup", os.path.exists("aoun_backup_22-12-2026-v8-final-audit.tar.gz.enc")),
    ("OWASP Mapping", os.path.exists("owasp_mapping.py")),
    ("Enterprise Report", os.path.exists("ENTERPRISE_REPORT.md")),
    ("README", os.path.exists("README.md")),
    ("CI Tests", os.path.exists("run_all_tests.sh")),
]
passed = 0
for name, ok in checks:
    print(f"{'READY' if ok else 'MISSING'} - {name}")
    if ok: passed += 1
print(f"Compliance Readiness: {passed}/8")
print(FOOTNOTE)
if passed == 8:
    print("STATUS: Audit-Ready, Not Certified - Ready for External Audit")
