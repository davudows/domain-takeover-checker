#!/usr/bin/env bash
#
# takeover_check.sh
#
# Created by: Davut Eren
# Company: Nordis Global Siber Güvenlik Sistemleri Tic. Ltd. Şti.
# Contact: davut.eren@nordisglobal.com
# Date: 2025-09-19
#
# Domain takeover check automation with .tr fallback whois support.
#

CSV_OUT="/tmp/takeover_results_$(date +%s).csv"

progress_bar() {
    local current=$1
    local total=$2
    echo "[*] ($current/$total) Checking $3 ..."
}

check_domain() {
    local domain=$1

    local whois_expiry="unknown"
    local days_to_expire="unknown"
    local registrar="unknown"
    local registered="unknown"
    local resolves_A="none"
    local resolves_CNAME="none"
    local cname_targets=""
    local ssl_expiry="none"
    local takeover_flag="No"
    local notes=""

    # WHOIS sorgusu (TR domain fallback)
    local whois_raw=""
    if [[ "$domain" == *.tr ]]; then
        whois_raw=$(whois -h whois.nic.tr "$domain" 2>/dev/null || whois "$domain" 2>/dev/null)
    else
        whois_raw=$(whois "$domain" 2>/dev/null)
    fi

    if [[ -n "$whois_raw" ]]; then
        whois_expiry=$(echo "$whois_raw" | grep -iE "Expiry|Expiration|paid-till|Expires on" | head -n1 | awk -F: '{print $2}' | xargs)
        registrar=$(echo "$whois_raw" | grep -i "Registrar" | head -n1 | awk -F: '{print $2}' | xargs)
        registered=$(echo "$whois_raw" | grep -i "Created" | head -n1 | awk -F: '{print $2}' | xargs)

        [[ -z "$whois_expiry" ]] && whois_expiry="unknown"
        [[ -z "$registrar" ]] && registrar="unknown"
        [[ -z "$registered" ]] && registered="unknown"

        if [[ "$whois_expiry" != "unknown" ]]; then
            local exp_ts=$(date -d "$whois_expiry" +%s 2>/dev/null || echo 0)
            local now_ts=$(date +%s)
            if [[ $exp_ts -gt 0 ]]; then
                days_to_expire=$(( (exp_ts - now_ts) / 86400 ))
            fi
        fi
    fi

    # DNS sorguları
    resolves_A=$(dig +short A "$domain" | tr '\n' ';' | sed 's/;$//')
    [[ -z "$resolves_A" ]] && resolves_A="none"

    resolves_CNAME=$(dig +short CNAME "$domain" | tr '\n' ';' | sed 's/;$//')
    [[ -z "$resolves_CNAME" ]] && resolves_CNAME="none"
    cname_targets="$resolves_CNAME"

    # SSL sertifika süresi
    ssl_expiry=$(echo | timeout 5 openssl s_client -connect "${domain}:443" -servername "$domain" 2>/dev/null \
        | openssl x509 -noout -enddate 2>/dev/null \
        | cut -d= -f2)
    [[ -z "$ssl_expiry" ]] && ssl_expiry="none"

    # Risk belirleme
    if [[ "$whois_expiry" == "unknown" || "$resolves_A" == "none" ]]; then
        takeover_flag="Possible"
        notes="Domain may be expired or misconfigured"
    fi

    echo "\"$domain\",\"$whois_expiry\",\"$days_to_expire\",\"$registrar\",\"$registered\",\"$resolves_A\",\"$resolves_CNAME\",\"$cname_targets\",\"$ssl_expiry\",\"$takeover_flag\",\"$notes\"" >> "$CSV_OUT"
}

# CSV başlık
echo "domain,whois_expiry,days_to_expire,registrar,registered,resolves_A,resolves_CNAME,cname_targets,ssl_expiry,takeover_flag,notes" > "$CSV_OUT"

DOMAINS=("$@")
if [[ ${#DOMAINS[@]} -eq 0 ]]; then
    mapfile -t DOMAINS < /dev/stdin
fi

total=${#DOMAINS[@]}
count=0
for d in "${DOMAINS[@]}"; do
    ((count++))
    progress_bar $count $total "$d"
    check_domain "$d"
done

echo
echo "✅ Scan completed. Results saved to: $CSV_OUT"
echo
echo "===== Results Table ====="
column -t -s, "$CSV_OUT" | less -FX

echo
echo "===== Summary ====="
risk_found=0
while IFS=, read -r domain whois_expiry days_to_expire registrar registered resolves_A resolves_CNAME cname_targets ssl_expiry takeover_flag notes; do
    [[ "$domain" == "domain" ]] && continue
    if [[ "$takeover_flag" =~ Possible|High ]]; then
        echo "$domain .................... ⚠️ Risk Var"
        risk_found=1
    else
        echo "$domain .................... ✅ Risk Yok"
    fi
done < "$CSV_OUT"

if [[ $risk_found -eq 1 ]]; then
    echo
    echo "⚠️ Genel Sonuç: Takeover riski olan domain(ler) mevcut!"
else
    echo
    echo "✅ Genel Sonuç: Hiç takeover riski bulunamadı."
fi

