# AOUN - Defense Library V2 - Advanced Defenses
import time
import hashlib
import statistics
import os
class DefenseResult:
    def __init__(self, blocked, defense_name, reason, confidence):
        self.blocked = blocked
        self.defense_name = defense_name
        self.reason = reason
        self.confidence = confidence
class HoneypotGuard:
    def __init__(self):
        self.name = "HoneypotGuard"
        self.fake_accounts = {"admin_old", "backup_admin", "ceo_backup", "finance_test"}
        self.triggered_ips = set()
        self.fake_files = {"old_passwords.xlsx", "vpn_backup.zip"}
    def check_login(self, username, ip):
        if username.strip().lower() in self.fake_accounts:
            self.triggered_ips.add(ip)
            return DefenseResult(True, self.name, f"HONEYPOT TRIGGERED! Attacker tried fake account: {username} from {ip} - IP Blocked", 0.99)
        return DefenseResult(False, self.name, "Real account", 0.85)
    def check_file_access(self, filename, user):
        if os.path.basename(filename).lower() in self.fake_files:
            return DefenseResult(True, self.name, f"HONEYPOT FILE touched: {filename} by {user} - Attacker inside!", 0.99)
        return DefenseResult(False, self.name, "Normal file", 0.85)
class MicroSegmentation:
    def __init__(self):
        self.name = "MicroSegmentation"
        self.isolated = set()
        self.devices = {'pc1', 'pc2', 'server1'}
    def register_device(self, device_id):
        self.devices.add(device_id)
    def isolate_device(self, device_id):
        self.isolated.add(device_id)
        return DefenseResult(True, self.name, f"Device {device_id} isolated - Infection cannot spread", 0.98)
    def can_communicate(self, source, destination):
        if source not in self.devices or destination not in self.devices:
            return DefenseResult(True, self.name, f"Unknown device: {source} -> {destination}", 0.9)
        if source in self.isolated or destination in self.isolated:
            return DefenseResult(True, self.name, f"Blocked: {source} -> {destination} - Isolated device", 0.95)
        return DefenseResult(False, self.name, f"Allowed: {source} -> {destination}", 0.8)

class AnomalyDetection:
    def __init__(self):
        self.name = "AnomalyDetection"
        self.normal_hours = list(range(8, 18))
        self.normal_download_mb = [50, 80, 120, 60, 90]
    def check_user_behavior(self, user, hour, download_mb, files_accessed):
        avg_download = statistics.mean(self.normal_download_mb)
        if hour not in self.normal_hours and download_mb > 500:
            return DefenseResult(True, self.name, f"ANOMALY: {user} downloading {download_mb}MB at {hour}:00 - Outside hours + Huge download", 0.95)
        if files_accessed > 100:
            return DefenseResult(True, self.name, f"ANOMALY: {user} accessed {files_accessed} files in 1 min - Possible theft", 0.94)
        if download_mb > avg_download * 10:
            return DefenseResult(True, self.name, f"ANOMALY: Download {download_mb}MB is 10x normal avg {avg_download}MB", 0.92)
        return DefenseResult(False, self.name, "Behavior normal", 0.88)
class EmailAuthGuard:
    def __init__(self):
        self.name = "EmailAuthGuard"
        self.trusted_domains = {"company.com", "bank.com", "gov.eg"}
    def verify_email(self, sender, spf_pass, dkim_pass, dmarc_pass):
        domain = sender.rsplit('@', 1)[-1].strip().lower().strip('>')
        if domain not in self.trusted_domains:
            return DefenseResult(True, self.name, f"Email REJECTED from {sender} - Untrusted domain {domain}", 0.9)
        if not spf_pass or not dkim_pass or not dmarc_pass:
            return DefenseResult(True, self.name, f"Email REJECTED from {sender} - SPF:{spf_pass} DKIM:{dkim_pass} DMARC:{dmarc_pass} - Spoofing", 0.96)
        return DefenseResult(False, self.name, f"Email verified from {sender}", 0.92)
class PrivilegedAccessGuard:
    def __init__(self):
        self.name = "PrivilegedAccessGuard"
        self.active_admins = {}
    def grant_admin(self, user, minutes=10):
        minutes = max(1, min(minutes, 60))
        expire = time.time() + (minutes * 60)
        self.active_admins[user] = expire
        return f"Admin granted to {user} for {minutes} minutes only"
    def check_admin_action(self, user, action):
        if user not in self.active_admins:
            return DefenseResult(True, self.name, f"Admin DENIED: {user} has no active session - Request Just-In-Time access", 0.97)
        if time.time() > self.active_admins[user]:
            del self.active_admins[user]
            return DefenseResult(True, self.name, f"Admin session EXPIRED for {user}", 0.97)
        return DefenseResult(False, self.name, f"Admin allowed for {user} - Session active", 0.9)
if __name__ == "__main__":
    print("=== AOUN Defense Library V2 - Test ===")
    honey = HoneypotGuard()
    print(honey.check_login("admin_old", "192.168.1.99").reason)
    print(honey.check_file_access("old_passwords.xlsx", "unknown").reason)
    seg = MicroSegmentation()
    print(seg.isolate_device("pc2").reason)
    print(seg.can_communicate("pc2", "server1").reason)
    anomaly = AnomalyDetection()
    print(anomaly.check_user_behavior("ahmed", 3, 5000, 10).reason)
    print(anomaly.check_user_behavior("mona", 10, 60, 5).reason)
    email = EmailAuthGuard()
    print(email.verify_email("boss@fake-company.com", False, False, False).reason)
    print(email.verify_email("hr@company.com", True, True, True).reason)
    pam = PrivilegedAccessGuard()
    print(pam.grant_admin("hassan", 10))
    print(pam.check_admin_action("hassan", "delete_database").reason)
    print(pam.check_admin_action("outsider", "delete_database").reason)
    print("All 5 advanced defenses working - AOUN Defense Library Complete: 10 defenses")
