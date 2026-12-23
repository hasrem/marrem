# AOUN - Defense Library V1
# Philosophy: Zero Trust + Behavioral Defense
import time
import hashlib
class DefenseResult:
    def __init__(self, blocked, defense_name, reason, confidence):
        self.blocked = blocked
        self.defense_name = defense_name
        self.reason = reason
        self.confidence = confidence
class ZeroTrustGuard:
    def __init__(self):
        self.name = "ZeroTrustGuard"
        self.trusted_devices = set()
    def verify_request(self, user_id, device_id, location, action):
        risk_score = 0
        location = str(location).strip().lower()
        action = str(action).strip().lower()
        if device_id not in self.trusted_devices:
            risk_score += 40
        if location == "unknown":
            risk_score += 30
        if action in ["transfer_money", "download_all_files", "change_admin"]:
            risk_score += 30
        if risk_score >= 70:
            return DefenseResult(True, self.name, f"Request Denied - Risk {risk_score}: Untrusted device + Sensitive action", 0.95)
        return DefenseResult(False, self.name, f"Allowed - Risk {risk_score}", 0.9)
class BehavioralEDR:
    def __init__(self):
        self.name = "BehavioralEDR"
        self.files_encrypted_count = 0
        self.canary_files = {"salary_2026.xlsx", "passwords.txt", "secret.docx"}
    def check_file_action(self, filename, action):
        filename = str(filename).replace("\\", "/").rsplit("/", 1)[-1].lower()
        action = str(action).strip().lower()
        if filename in self.canary_files and action in ("modify", "delete", "encrypt", "rename"):
            return DefenseResult(True, self.name, f"Ransomware Attack! Canary file touched: {filename} - Isolate device immediately", 0.99)
        if action == "encrypt":
            self.files_encrypted_count += 1
            if self.files_encrypted_count > 5:
                return DefenseResult(True, self.name, f"Mass Encryption: {self.files_encrypted_count} files - Kill Switch Activated", 0.98)
        return DefenseResult(False, self.name, "Normal behavior", 0.85)
class VoiceDeepfakeGuard:
    def __init__(self):
        self.name = "VoiceDeepfakeGuard"
    def analyze_voice(self, voice_sample_info):
        score = 0
        if not all(k in voice_sample_info for k in ("breathing", "frequency_variance", "pause_pattern")):
            return DefenseResult(True, self.name, "Voice REJECTED - Missing voice features", 0.9)
        if voice_sample_info.get("breathing", 1) < 0.2:
            score += 40
        if voice_sample_info.get("frequency_variance", 100) < 10:
            score += 40
        if str(voice_sample_info.get("pause_pattern", "natural")).strip().lower() == "robotic":
            score += 20
        if score >= 60:
            return DefenseResult(True, self.name, f"Fake Voice Deepfake Detected - Score {score} - Reject Transfer", 0.93)
        return DefenseResult(False, self.name, f"Real Voice - Score {score}", 0.88)
class ImmutableBackup:
    def __init__(self):
        self.name = "ImmutableBackup"
        self.backups = {}
    def create_backup(self, file_name, content):
        if file_name in self.backups:
            return f"Backup REJECTED: {file_name} already exists and is immutable"
        file_hash = hashlib.sha256(content.encode()).hexdigest()
        self.backups[file_name] = {"hash": file_hash, "content": content, "locked": True, "created": time.time()}
        return f"Protected Backup: {file_name} - Hash: {file_hash[:12]}"
    def try_delete(self, file_name):
        if file_name in self.backups and self.backups[file_name]["locked"]:
            return DefenseResult(True, self.name, f"Delete Backup Attempt Rejected - Immutable File Protected: {file_name}", 1.0)
        return DefenseResult(False, self.name, "No Backup Found", 0.5)
class MFAGuard:
    def __init__(self):
        self.name = "MFAGuard"
    def check_money_request(self, sender_email, amount, is_urgent, second_factor_passed):
        if amount > 50000 and is_urgent and not second_factor_passed:
            return DefenseResult(True, self.name, f"Possible BEC: Urgent request {amount} EGP from {sender_email} - Second confirmation required", 0.96)
        if not second_factor_passed:
            return DefenseResult(True, self.name, "MFA Required Before Any Transfer", 0.90)
        return DefenseResult(False, self.name, "Transfer Allowed - Verified", 0.95)
if __name__ == "__main__":
    print("=== AOUN Defense Library V1 - Test ===")
    zt = ZeroTrustGuard()
    print(zt.verify_request("hassan", "new_laptop", "unknown", "transfer_money").reason)
    edr = BehavioralEDR()
    print(edr.check_file_action("salary_2026.xlsx", "modify").reason)
    voice = VoiceDeepfakeGuard()
    print(voice.analyze_voice({"breathing": 0.05, "frequency_variance": 5, "pause_pattern": "robotic"}).reason)
    backup = ImmutableBackup()
    print(backup.create_backup("contracts.db", "important data"))
    print(backup.try_delete("contracts.db").reason)
    mfa = MFAGuard()
    print(mfa.check_money_request("boss@fake.com", 100000, True, False).reason)
    print("All 5 defenses working - AOUN now defends, not just detects")

