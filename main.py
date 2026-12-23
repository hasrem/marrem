#!/usr/bin/env python3

from datetime import datetime, timezone
import platform
import sys
import json

from logger import log_event

PROJECT = "AOUN Cyber Shield"
VERSION = "0.1.0"

def system_info():
    return {
        "python":sys. version.split()[0],
        "platform": platform.platform(),
        "architecture": platform.machine(),
        "timestamp": datetime.now(timezone.utc).isoformat()}
def security_status():
    return {
        "engine": "INITIALIZED",
        "mode": "PASSIVE",
        "network_scanning": False,
        "automatic_actions": False,
        "alerts": []
    }

def main():
    log_event("SYSTEM", "INFO", "AOUN Cyber Shield main program started")
    print("=" * 48)
    print(PROJECT)
    print("Version:", VERSION)
    print("=" * 48)
    print("System Information:")
    print(json.dumps(system_info(), indent=2))
    print("\nSecurity Engine:")
    print(json.dumps(security_status(), indent=2))
    print("\nAOUN Cyber Shield initialized successfully.")
    print("No external system accessed.")
    print("=" * 48)

if __name__ == "__main__":
    main()
