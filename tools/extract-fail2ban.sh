#!/usr/bin/env bash
# Extrae lineas de /var/log/fail2ban.log* a NDJSON normalizado.
# Uso: sudo bash tools/extract-fail2ban.sh [--days 30] [--log-dir /var/log]
set -euo pipefail

DAYS=30
LOG_DIR="${FAIL2BAN_LOG_DIR:-/var/log}"

usage() {
  cat <<'EOF'
Uso: extract-fail2ban.sh [opciones]
  --days N        Ventana en dias hacia atras (default: 30)
  --log-dir DIR   Directorio que contiene fail2ban.log* (default: /var/log)
  -h, --help      Muestra esta ayuda
Salida: NDJSON por stdout.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --days) DAYS="${2:?falta valor para --days}"; shift 2 ;;
    --log-dir) LOG_DIR="${2:?falta valor para --log-dir}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Opcion desconocida: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if ! [[ "$DAYS" =~ ^[0-9]+$ ]]; then
  echo "--days debe ser un numero entero >= 0" >&2
  exit 2
fi
if [[ ! -d "$LOG_DIR" ]]; then
  echo "Directorio de logs inexistente: $LOG_DIR" >&2
  exit 1
fi

AWK_BIN="${AWK_BIN:-gawk}"
if ! command -v "$AWK_BIN" >/dev/null 2>&1; then
  echo "Se requiere gawk (o definir AWK_BIN con un awk compatible con match de 3 argumentos)" >&2
  exit 1
fi

cutoff="$(date -d "$DAYS days ago" +%F)"

AWK_F2B='
function jesc(s) {
  gsub(/\\/, "\\\\", s)
  gsub(/"/, "\\\"", s)
  gsub(/\t/, "\\t", s)
  gsub(/\r/, "\\r", s)
  gsub(/\n/, "\\n", s)
  return s
}
{
  re = "^([0-9]{4}-[0-9]{2}-[0-9]{2}) ([0-9]{2}:[0-9]{2}:[0-9]{2}),([0-9]+) +([^ ]+) +\\[([0-9]+)\\]: +([A-Z]+) +(.*)$"
  if (!match($0, re, m)) next
  if (m[1] < cutoff) next
  ts = m[1] "T" m[2] "." m[3]
  printf "{\"source\":\"fail2ban\",\"logfile\":\"%s\",\"ts\":\"%s\",\"component\":\"%s\",\"pid\":%d,\"level\":\"%s\",\"message\":\"%s\"}\n", jesc(file), ts, jesc(m[4]), m[5] + 0, jesc(m[6]), jesc(m[7])
}
'

while IFS= read -r file; do
  [[ -z "$file" ]] && continue
  base="$(basename "$file")"
  if [[ "$file" == *.gz ]]; then
    reader=(gzip -dc "$file")
  else
    reader=(cat "$file")
  fi
  "${reader[@]}" | "$AWK_BIN" -v file="$base" -v cutoff="$cutoff" "$AWK_F2B"
done < <(find "$LOG_DIR" -maxdepth 1 -type f -name 'fail2ban.log*' -print | sort)
