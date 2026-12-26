# AOUN Security System

## Versions
- V2.0 - V2.8: WAF + Rate Limiter + DDoS + Logger + Signatures + API - PASS
- v26: Log
- v27: Attack Library
- v28-waf-linked: Attack Library + Defense Library linked in aoun_waf_v3.py
- v29-server-v3-linked: Flask server linked to WAF V3

## Architecture
- attack_library: detects attack keywords and category
- defense_library_v2.py: HoneypotGuard.check_login(username, ip)
- aoun_waf_v3.py: check_request(ip, path, query), log_attack(...)
- server.py: Flask API on port 5000, uses check_request
- server_old.py: old server with manual is_attack list
- auto_backup.sh: automatic encrypted backup

## Run
python server.py

## Browser Tests - PASS
- 127.0.0.1:5000/test?q=hello -> Aman
- 127.0.0.1:5000/test?q=or 1=1 -> BLOCKED - ScriptKiddie - or 1=1
- 127.0.0.1:5000/admin_old -> BLOCKED - Honeypot Trap

## Backup
./auto_backup.sh v29-server-v3-linked
Result: Auto Backup PASS

## Evasion Map - Complete (v1.0-map-complete)
30 evasion rounds, each 16 attack cases, all blocked 16/16.
- waf.py: WAFGuard, 43 pattern categories, 358 lines
- test_evasion1.py ... test_evasion30.py: round tests
- run_all.py: full regression + innocent traffic (0 false positives)
- 65 commits, encrypted backup v69 (312 files)
- Rounds covered: SQLi, XSS, RCE, LFI, SSRF, XXE, SSTI, NoSQL, LDAP,
  JWT, GraphQL, WebSocket, HTTP2, Cache, Crypto, Race, Business Logic,
  Cloud Metadata, and a final mixed round
