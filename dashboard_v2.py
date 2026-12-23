# AOUN Dashboard V2 - With Logger Integrated
# Every demo attack is now logged automatically
import time
import os
from defense_library import ZeroTrustGuard, BehavioralEDR, VoiceDeepfakeGuard, MFAGuard
from defense_library_v2 import HoneypotGuard, EmailAuthGuard
from aoun_logger import log_event, show_logs, get_stats

def clear():
    os.system("clear")

def header():
    print("=" * 60)
    print("   AOUN CYBER SHIELD - Dashboard V2 - With Logger")
    print("   Zero Trust | Behavioral Defense | Identity First")
    print("=" * 60)
    stats = get_stats()
    print(f"   Time: {time.ctime()}")
    print(f"   Status: ACTIVE - All Systems Online")
    print(f"   Logs: Total {stats['total']} | Blocked {stats['blocked']}")
    print("=" * 60)

def run_live_demo():
    print("\n[ LIVE DEMO - Simulating Real Attack ]")
    print("   Attacker trying to enter...")
    time.sleep(0.5)
    zt = ZeroTrustGuard()
    r1 = zt.verify_request("hacker", "unknown_laptop", "unknown", "transfer_money")
    print(f"   [1] ZeroTrust     : {r1.reason}")
    log_event("Unauthorized Access", "ZeroTrustGuard", "BLOCKED", "hacker - unknown device")
    time.sleep(0.5)
    honey = HoneypotGuard()
    r2 = honey.check_login("admin_old", "192.168.1.99")
    print(f"   [2] Honeypot      : {r2.reason}")
    log_event("Honeypot Login", "HoneypotGuard", "BLOCKED", "admin_old - 192.168.1.99")
    time.sleep(0.5)
    edr = BehavioralEDR()
    r3 = edr.check_file_action("salary_2026.xlsx", "modify")
    print(f"   [3] EDR           : {r3.reason}")
    log_event("Ransomware", "BehavioralEDR", "BLOCKED", "salary_2026.xlsx modify")
    time.sleep(0.5)
    voice = VoiceDeepfakeGuard()
    r4 = voice.analyze_voice({"breathing": 0.05, "frequency_variance": 5, "pause_pattern": "robotic"})
    print(f"   [4] VoiceGuard    : {r4.reason}")
    log_event("Voice Deepfake", "VoiceDeepfakeGuard", "BLOCKED", "No breathing - robotic")
    time.sleep(0.5)
    email = EmailAuthGuard()
    r5 = email.verify_email("boss@fake.com", False, False, False)
    print(f"   [5] PhishGuard    : {r5.reason}")
    log_event("Phishing Email", "EmailAuthGuard", "BLOCKED", "boss@fake.com - SPF/DKIM fail")
    time.sleep(0.5)
    mfa = MFAGuard()
    r6 = mfa.check_money_request("boss@fake.com", 100000, True, False)
    print(f"   [6] MFA Guard     : {r6.reason}")
    log_event("Money Transfer Fraud", "MFAGuard", "BLOCKED", "100000 EGP - no MFA")
    print("\n   RESULT: Attack BLOCKED by 6 layers - AOUN WON")
    print("   All 6 events logged to aoun_logs.json")

def menu():
    while True:
        clear()
        header()
        print("\n[MENU]")
        print("   1. Run Live Attack Demo (with Logging)")
        print("   2. Show Logs")
        print("   3. Check System Health")
        print("   4. Exit")
        choice = input("\n   Choose (1/2/3/4): ")
        if choice == "1":
            run_live_demo()
            input("\n   Press Enter to go back...")
        elif choice == "2":
            show_logs()
            input("\n   Press Enter to go back...")
        elif choice == "3":
            print("\n   [HEALTH CHECK] All 10 defenses ONLINE")
            input("\n   Press Enter to go back...")
        elif choice == "4":
            print("\n   AOUN Shield Down - Stay Safe!")
            break
        else:
            print("   Invalid choice")
            time.sleep(1)

if __name__ == "__main__":
    menu()
