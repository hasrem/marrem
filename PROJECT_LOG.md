# AOUN Project Log
## Status
Real local operation, not simulation, not full production.
Flask server port 5000 + WAF + Honeypot + hash logger + encrypted backup working locally.
Missing: deployment, real traffic, network-level IP blocking, database.

## Components
WAF, Rate Limiter, DDoS, Secure Logger, signatures, API
Files: main.py, defense_library.py, defense_library_v2.py, aoun_waf_v3.py, server.py, logger.py, verify_integrity.py, advance_anchor.py

## Tests PASS
/test?q=hello allowed
/test?q=or 1=1 BLOCKED
/admin_old BLOCKED Honeypot

## Backup v37
requirements.txt was missing because tar line had no *.txt
Fixed tar line, added *.txt, size 35K to 37K
First decrypt failed: password asked once, no confirmation
Re-ran backup v37-production PASS, decrypt verified, requirements.txt inside
Encryption: AES-256-CBC + Salt + PBKDF2
Password is never written in any file

## Next
1. auto_backup.sh ask password twice
2. New backup and verify decrypt
3. Choose: deployment or stronger WAF

## WAF hardening
normalize(): URL decode x3, /**/ to space, collapse whitespace, lower
Before: 4 of 6 shaped attacks bypassed. After: 6 of 6 blocked, 5 of 5 normal allowed
Path was not scanned: /union%20select was ALLOWED
Fixed: detect_attack(path + " " + query), now BLOCKED

## Global WAF
WAF was only inside /test and /admin_old, checking q only
Attack in other param x was ALLOWED
Fixed: WAF in before_request on path+query+body+headers (except X-API-Key)
Test: normal 200, other param 403, header 403, body 403

## Backup script fix
tar was created before password prompt
Mismatch left unencrypted tar with .api_key inside
Password was in process list via -pass pass:
openssl failure still printed PASS
Fixed: password first, -pass env:BP, fail exits and cleans
Test: intentional Mismatch, no tar left

## Backup was incomplete
Script used top-level globs only
14 folders were outside backup: docs, tests, anchors, attack library...
Fixed: tar whole project, exclude AOUN_backup, __pycache__, *.enc

## Backup off Termux
36 .enc files were inside project folder only
AOUN_backup is old unencrypted snapshot, was excluded
Fixed: include it, auto-copy .enc to ~/storage/downloads
Verified v42 copy by matching sha256
v43 uploaded off-device (renamed .zip, file manager hides .enc)
Script now copies to ~/storage/shared/AOUN_Backups as .zip
XSS fixed: html.escape(q) in /test
Removed duplicate check_request in /test, deleted /admin_old route
NOTE: / is public (no API key), /admin_old path blocked 403 by WAF
Root minimized to OK, CSP + Referrer-Policy headers added
API key compare_digest, .api_key 600 / 32 chars
MAX_CONTENT_LENGTH 64KB (413 on huge body)
WAF 403 no payload reflection, startswith BLOCKED fix
Removed test123/admin123/password123 false positives
ScriptKiddie checked last for correct category
Rate limit ban expires 5 min (was permanent)
DDoS blocked requests no longer counted in window
Rate check moved before WAF
Honeypot case-insensitive, basename check, records triggered IPs
MicroSegmentation blocks both directions + unknown devices
PAM grant capped at 60 min
EmailAuthGuard actually checks trusted_domains
Defense V1: ZeroTrust+EDR case/path bypass fixed, canary encrypt/delete
VoiceDeepfake fail-closed on missing features
ImmutableBackup refuses overwrite
Integrity: verify_chain added, empty chain guard
Merkle: odd-count proof fixed to match root duplication
Merkle: odd-count proof fixed to match root duplication
Merkle: odd-count proof fixed to match root duplication
Merkle: odd-count proof fixed to match root duplication
crypto_gcm: real encrypt/decrypt functions, tamper+AAD tested PASS, removed fake TLS claim
integrity: path param added, real tamper test PASS (original True, tampered False)
logger: verify_log path param, tamper test PASS
logger: verify_log path param, tamper test PASS
aoun_logger: hash chain added, corrupt-file wipe removed, tamper test PASS
archived unused secure_logger.py (deleted log on import) and waf_logger.py
aoun CLI roundtrip encrypt/decrypt PASS
server.py test_client PASS 200/401/200/403, archived server_v29/v31
waf_report_v2 measured: 6/6 attacks, 0/6 FP, evasion 8/8 blocked; aoun_config claims made honest
archived api_server/server_old (no auth), devanse typo stub, compliance_check v1
waf.py SSRF FP fixed (removed internal,/admin); dashboard_waf labels honest
waf.py SSRF FP fixed (removed internal,/admin); dashboard_waf labels honest
honesty pass: provenance/aoun_report/economic claims replaced with measured/assumed
