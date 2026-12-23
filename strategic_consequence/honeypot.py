import json, pathlib, time
class Honeypot:
    def __init__(self, lib_path="aoun_attack_library/attacks/qilin.json", trap_dir="aoun_honeypot"):
        self.trap_dir = pathlib.Path(trap_dir)
        self.trap_dir.mkdir(exist_ok=True)
        data = json.loads(pathlib.Path(lib_path).read_text())
        self.extensions = data.get("honeypot_extensions", [".docx",".xlsx",".pdf",".db",".sql",".bak"])
        self.touched = []
    def deploy(self):
        created = []
        for i, ext in enumerate(self.extensions):
            f = self.trap_dir / f"important_backup_{i}{ext}"
            f.write_text("AOUN_HONEYPOT_DO_NOT_TOUCH")
            created.append(str(f))
        return created
    def check_touch(self, filepath: str):
        p = pathlib.Path(filepath)
        if "aoun_honeypot" in str(p) or p.name.startswith("important_backup_"):
            self.touched.append({"file": str(p), "time": time.time()})
            return {"honeypot_touch": True, "file": str(p), "counter_action": "isolate_and_quarantine", "reason": "Ransomware touched trap file - using its own target list against it"}
        return {"honeypot_touch": False}
