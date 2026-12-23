#!/usr/bin/env bash
# Captura el estado en vivo de fail2ban y UFW en JSON.
# Uso: sudo bash tools/collect-status.sh > data/raw/status.json
set -euo pipefail

FAIL2BAN_CMD="${FAIL2BAN_CLIENT:-fail2ban-client}"
UFW_CMD="${UFW_BIN:-ufw}"
collected_at="$(date -Iseconds)"

if ! command -v jq >/dev/null 2>&1; then
  echo "Se requiere jq para collect-status.sh" >&2
  exit 1
fi

# --- fail2ban ---
f2b_available=false
f2b_error=""
jails_json='{}'

if command -v "$FAIL2BAN_CMD" >/dev/null 2>&1; then
  if f2b_root_out="$("$FAIL2BAN_CMD" status 2>&1)"; then
    f2b_available=true
    jail_list="$(printf '%s\n' "$f2b_root_out" | awk -F: '/Jail list:/{print $2}' | tr ',' ' ')"
    for jail in $jail_list; do
      [[ -z "$jail" ]] && continue
      if ! jail_out="$("$FAIL2BAN_CMD" status "$jail" 2>&1)"; then
        continue
      fi
      currently="$(printf '%s\n' "$jail_out" | awk -F'\t' '/Currently banned:/{gsub(/[^0-9]/,"",$2); print $2; exit}')"
      total="$(printf '%s\n' "$jail_out" | awk -F'\t' '/Total banned:/{gsub(/[^0-9]/,"",$2); print $2; exit}')"
      banned_line="$(printf '%s\n' "$jail_out" | awk -F'\t' '/Banned IP list:/{print $2; exit}')"
      banned_json="$(jq -Rn --arg line "$banned_line" '$line | split(" ") | map(select(length > 0))')"
      jails_json="$(printf '%s' "$jails_json" | jq \
        --arg jail "$jail" \
        --argjson currently "${currently:-0}" \
        --argjson total "${total:-0}" \
        --argjson ips "$banned_json" \
        '. + {($jail): {currentlyBanned: $currently, totalBanned: $total, bannedIps: $ips}}')"
    done
  else
    f2b_error="$f2b_root_out"
  fi
else
  f2b_error="fail2ban-client no encontrado"
fi

fail2ban_json="$(jq -n \
  --argjson available "$f2b_available" \
  --arg error "$f2b_error" \
  --argjson jails "$jails_json" \
  '{available: $available, error: (if $error == "" then null else $error end), jails: $jails}')"

# --- ufw ---
ufw_available=false
ufw_status=""
ufw_raw=""
ufw_error=""

if command -v "$UFW_CMD" >/dev/null 2>&1; then
  if ufw_out="$("$UFW_CMD" status verbose 2>&1)"; then
    ufw_available=true
    ufw_raw="$ufw_out"
    ufw_status="$(printf '%s\n' "$ufw_out" | awk -F: '/^Status:/{gsub(/^ +| +$/,"",$2); print $2; exit}')"
  else
    ufw_error="$ufw_out"
  fi
else
  ufw_error="ufw no encontrado"
fi

ufw_json="$(jq -n \
  --argjson available "$ufw_available" \
  --arg status "$ufw_status" \
  --arg raw "$ufw_raw" \
  --arg error "$ufw_error" \
  '{available: $available, status: $status, raw: $raw, error: (if $error == "" then null else $error end)}')"

jq -n \
  --arg collectedAt "$collected_at" \
  --argjson fail2ban "$fail2ban_json" \
  --argjson ufw "$ufw_json" \
  '{collectedAt: $collectedAt, fail2ban: $fail2ban, ufw: $ufw}'
