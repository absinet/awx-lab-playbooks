#!/usr/bin/env bash
#
# emudhra_remediator.sh - Ubuntu eMudhra / emSign Certificate Scanner & Stripper
#
# Ifthikhar Barrie, Senior Infrastructure Engineer, ABS UNIX
#
# Default Mode: Scans and prints findings (Server Name/IP, Location, File Name).
# Execute Mode (-x): Backs up affected files to a tar.gz archive in /var/tmp,
#                    creates a backout procedure doc, and removes weak eMudhra certificates.
#

set -euo pipefail

# --- Configuration & Defaults ---
EXECUTE_MODE=false
BACKUP_DIR="/var/tmp/emudhra_cleanup_$(date +%Y%m%d_%H%M%S)"
TAR_FILE="${BACKUP_DIR}/emudhra_certs_backup.tar.gz"
BACKOUT_FILE="${BACKUP_DIR}/RESTORE_PROCEDURE.txt"

# Get System Hostname and IP for output reporting
SERVER_HOST="$(hostname)"
SERVER_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || echo "127.0.0.1")"
SERVER_NAME="${SERVER_HOST} (${SERVER_IP})"

# --- Target Fingerprints (SHA-256 without colons, uppercase) ---
TARGET_FINGERPRINTS=(
    "42C4ACCD12C4F59597925E1A08A7A90102608543809308D50EC427E118BA1493"
    "1712BA8B448F3F2A91DBC5A766FCDDBE"
    "98B896625C0C230ADEEC3EB2CF6AAD5001ECF9156A68644E82374CE5833BC25B"
    "2AAC6A1FA479778A0BD43579BD832699"
    "E7568FE6E12331F4FD7DE61DA4C7559D0F8EB192A218D4741A3BA75184333838"
    "D0E54E86505D180F1DFF99EFD3199512"
    "0164D7CEAE5BB909C272AF151FF44B1177AE9B47D9424B94F1D9558C30934D19"
    "979158B7368BF648683BB2AA39B02E72"
    "CB6E15165AC802E9B3F993F16C25D41F4E81C21EBDE71AE1B012AC00BF9C7C3F"
    "E1842CC5086C4B67F7BE5B2039DE9489"
    "432EC25F0D28DE9006D97BF752F17BBB2CD41F669933FCB072D9A1148D0261F3"
    "7B00529199C2FD01B2174EB58F07021F"
    "9E39DE2881273ACC225A149C72BA3E0F51424963669AB633EE1DC7DF5DB067B4"
    "4B2460A466F95FD40113BCDCCA2CEB29B3B093921DE45474DA7DF48874C630B1"
    "86A1ECBA089C4A8D3BBE2734C612BA341D813E043CF9E8A862CD5C57A36BBE6B"
    "40F6AF0346A99AA1CD1D555A4E9CCE62C7F9634603EE406615833DC8C8D00367"
    "125609AA301DA0A249B97A8239CB6A34216F44DCAC9F3954B14292F2E8C8608F"
    "BC4D809B15189D78DB3E1D8CF4F9726A795DA1643CA5F1358E1DDB0EDC0D7EB3"
)

TEXT_PATTERNS="eMudhra|emSign"

SCAN_DIRS=(
    "/etc/ssl"
    "/usr/share/ca-certificates"
    "/usr/local/share/ca-certificates"
    "/etc/pki"
    "/etc/nginx"
    "/etc/apache2"
)

# Parse command line flags
while getopts "x" opt; do
  case ${opt} in
    x )
      EXECUTE_MODE=true
      ;;
    \? )
      echo "Usage: $0 [-x]"
      echo "  (No flags) : Scan only and print output table."
      echo "  -x         : Backup affected files, remove eMudhra certs, and create backout doc."
      exit 1
      ;;
  esac
done

# Check fingerprint match
is_target_fp() {
    local fp="$1"
    for target in "${TARGET_FINGERPRINTS[@]}"; do
        if [[ "$fp" == *"$target"* ]]; then
            return 0
        fi
    done
    return 1
}

# Evaluate a single certificate block
check_cert_block() {
    local cert_text="$1"
    local fp issuer subject
    
    fp=$(echo "$cert_text" | openssl x509 -noout -fingerprint -sha256 2>/dev/null | tr -d ':' | sed 's/SHA256 Fingerprint=//' | tr '[:lower:]' '[:upper:]')
    issuer=$(echo "$cert_text" | openssl x509 -noout -issuer 2>/dev/null | sed 's/issuer=//')
    subject=$(echo "$cert_text" | openssl x509 -noout -subject 2>/dev/null | sed 's/subject=//')

    if [[ -z "$fp" ]]; then
        return 1
    fi

    if is_target_fp "$fp" || echo "$issuer" | grep -iqE "$TEXT_PATTERNS" || echo "$subject" | grep -iqE "$TEXT_PATTERNS"; then
        return 0
    fi
    return 1
}

CA_CONF="/etc/ca-certificates.conf"
CA_SOURCE_DIR="/usr/share/ca-certificates"
CA_BUNDLE="/etc/ssl/certs/ca-certificates.crt"

# Print each PEM certificate in a file, NUL-terminated
split_certs() {
    local line block="" inside=false
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%$'\r'}"
        [[ "$line" == *"-----BEGIN CERTIFICATE-----"* ]] && { inside=true; block=""; }
        [[ "$inside" == true ]] && block+="$line"$'\n'
        if [[ "$inside" == true && "$line" == *"-----END CERTIFICATE-----"* ]]; then
            printf '%s\0' "$block"
            inside=false
        fi
    done < "$1"
}

# Copy a file minus matching certificates; keys and other text are kept
strip_certs() {
    local line block="" inside=false
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ "$line" == *"-----BEGIN CERTIFICATE-----"* ]] && { inside=true; block=""; }
        if [[ "$inside" == false ]]; then
            printf '%s\n' "$line"
            continue
        fi
        block+="${line%$'\r'}"$'\n'
        if [[ "$line" == *"-----END CERTIFICATE-----"* ]]; then
            check_cert_block "$block" || printf '%s' "$block"
            inside=false
        fi
    done < "$1"
    [[ "$inside" == false ]] || printf '%s' "$block"
}

# Main script logic
main() {
    local affected_files=()
    
    # Print Output Table Header
    printf "%-30s | %-45s | %-35s\n" "SERVER NAME / IP" "LOCATION OF CERTIFICATE" "FILE NAME"
    printf "%-30s-+-%-45s-+-%-35s\n" "------------------------------" "---------------------------------------------" "-----------------------------------"

    # Scan phase
    for dir in "${SCAN_DIRS[@]}"; do
        [[ -d "$dir" ]] || continue
        
        while IFS= read -r -d '' file; do
            # Skip symlinks to avoid duplicate reporting/deletion of target files
            [[ -L "$file" ]] && continue

            # Skip CA files already disabled in ca-certificates.conf
            if [[ "$file" == "$CA_SOURCE_DIR"/* ]] && grep -qxF "!${file#"$CA_SOURCE_DIR"/}" "$CA_CONF" 2>/dev/null; then
                continue
            fi
            
            local has_weak_cert=false
            
            # Read cert blocks inside PEM file
            while IFS= read -r -d '' cert_block; do
                if check_cert_block "$cert_block"; then
                    has_weak_cert=true
                    break
                fi
            done < <(split_certs "$file")

            if [[ "$has_weak_cert" == true ]]; then
                affected_files+=("$file")
                local loc_dir
                loc_dir=$(dirname "$file")
                local f_name
                f_name=$(basename "$file")
                printf "%-30s | %-45s | %-35s\n" "$SERVER_NAME" "$loc_dir" "$f_name"
            fi
        done < <(find "$dir" -type f \( -name "*.crt" -o -name "*.pem" -o -name "*.cer" \) -print0 2>/dev/null)
    done

    # If no files found, exit cleanly
    if [[ ${#affected_files[@]} -eq 0 ]]; then
        echo -e "\n[+] Scan Complete: No eMudhra certificates detected."
        exit 0
    fi

    # Remediation & Backup phase (-x flag triggered)
    if [[ "$EXECUTE_MODE" == true ]]; then
        echo -e "\n[!] -x flag detected. Starting Backup and Remediation..."
        
        mkdir -p "$BACKUP_DIR"
        
        # 1. Create Archive of affected files inside /var/tmp
        local backup_files=("${affected_files[@]}")
        [[ -f "$CA_CONF" ]] && backup_files+=("$CA_CONF")
        tar -czf "$TAR_FILE" "${backup_files[@]}"
        echo "[+] Backup created successfully at: $TAR_FILE"

        # 2. Write Backout Procedure Document in /var/tmp directory
        cat <<EOF > "$BACKOUT_FILE"
================================================================================
                    EMUDHRA CERTIFICATE RESTORE / BACKOUT PROCEDURE
================================================================================
Timestamp: $(date)
Server Host/IP: $SERVER_NAME
Backup Archive: $TAR_FILE

DESCRIPTION:
This procedure restores the original certificate files that contained eMudhra / emSign
fingerprints prior to automated removal by emudhra_remediator.sh.

AFFECTED FILES INCLUDED IN BACKUP:
$(printf " - %s\n" "${affected_files[@]}")

RESTORATION INSTRUCTIONS:
1. Extract the backup archive from /var/tmp to root (/) to overwrite cleaned files:
   sudo tar -xzf "$TAR_FILE" -C /

2. Update Ubuntu's system CA trust store:
   sudo update-ca-certificates --fresh

3. Restart active web servers or dependent services:
   sudo systemctl restart nginx
   sudo systemctl restart apache2

================================================================================
EOF
        echo "[+] Backout procedure written to: $BACKOUT_FILE"

        # 3. Remove the certificates
        for file in "${affected_files[@]}"; do
            # The system bundle is generated; step 4 rebuilds it
            [[ "$file" == "$CA_BUNDLE" ]] && continue

            # Distro CAs: disable, so package upgrades don't re-enable them
            if [[ "$file" == "$CA_SOURCE_DIR"/* ]]; then
                local entry="${file#"$CA_SOURCE_DIR"/}"
                if grep -qxF "$entry" "$CA_CONF"; then
                    ENTRY="$entry" awk '$0 == ENVIRON["ENTRY"] {$0 = "!" $0} {print}' "$CA_CONF" > "$BACKUP_DIR/ca.conf.new"
                    cat "$BACKUP_DIR/ca.conf.new" > "$CA_CONF"
                    rm -f "$BACKUP_DIR/ca.conf.new"
                    echo "[+] Disabled in $CA_CONF: $entry"
                    continue
                fi
            fi

            local tmp_out
            tmp_out=$(mktemp)
            strip_certs "$file" > "$tmp_out"
            if grep -q '[^[:space:]]' "$tmp_out"; then
                cat "$tmp_out" > "$file"
            else
                rm -f "$file"
            fi
            rm -f "$tmp_out"
        done

        # 4. Rebuild the Ubuntu CA store (a failure here fails the job)
        if command -v update-ca-certificates &>/dev/null; then
            echo "[+] Updating system CA certificates..."
            update-ca-certificates --fresh >/dev/null
        fi

        echo -e "\n[+] Remediation complete! All eMudhra fingerprints removed."
    else
        echo -e "\n[i] Run mode: SCAN ONLY. Use '-x' flag to execute backup and removal."
    fi
}

main "$@"