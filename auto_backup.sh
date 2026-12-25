#!/bin/bash
DATE=$(date +%d-%m-%Y)
VERSION=${1:-auto}
FILE="aoun_backup_${DATE}-${VERSION}.tar.gz"
echo "=== AOUN Auto Backup v2.8 ==="
read -s -p "Backup password: " BP; echo
read -s -p "Repeat password: " BP2; echo
[ -n "$BP" ] && [ "$BP" = "$BP2" ] || { echo Mismatch; exit 1; }
export BP
echo "Creating: $FILE"
tar --exclude='__pycache__' --exclude='*.enc' --exclude='./.git' --exclude='waf.log*' --exclude='__pycache__' --exclude="./$FILE" -czf "$FILE" .
openssl enc -aes-256-cbc -salt -pbkdf2 -pass env:BP -in "$FILE" -out "${FILE}.enc" || { echo "Encrypt FAILED"; rm -f "$FILE"; exit 1; }
rm "$FILE"
unset BP BP2
mkdir -p ~/storage/shared/AOUN_Backups && cp "${FILE}.enc" ~/storage/shared/AOUN_Backups/"${FILE}.zip" 2>/dev/null && echo "Copied to AOUN_Backups"
ls -lh "${FILE}.enc"
echo "Auto Backup: PASS - $FILE.enc"
