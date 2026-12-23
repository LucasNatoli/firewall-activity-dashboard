#!/usr/bin/env bash
# Extrae eventos de los logs de nginx (access y error) a NDJSON normalizado.
# Uso: sudo bash tools/extract-nginx.sh [--days 30] [--log-dir /var/log/nginx] [--kind all|access|error]
set -euo pipefail

DAYS=30
LOG_DIR="${NGINX_LOG_DIR:-/var/log/nginx}"
KIND="all"

usage() {
  cat <<'EOF'
Uso: extract-nginx.sh [opciones]
  --days N        Ventana en dias hacia atras (default: 30)
  --log-dir DIR   Directorio de logs de nginx (default: /var/log/nginx)
  --kind TIPO     all | access | error (default: all)
  -h, --help      Muestra esta ayuda
Salida: NDJSON por stdout (una linea = un evento normalizado).
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --days) DAYS="${2:?falta valor para --days}"; shift 2 ;;
    --log-dir) LOG_DIR="${2:?falta valor para --log-dir}"; shift 2 ;;
    --kind) KIND="${2:?falta valor para --kind}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Opcion desconocida: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if ! [[ "$DAYS" =~ ^[0-9]+$ ]]; then
  echo "--days debe ser un numero entero >= 0" >&2
  exit 2
fi
case "$KIND" in
  all|access|error) ;;
  *) echo "--kind debe ser all, access o error" >&2; exit 2 ;;
esac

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

AWK_COMMON='
function jesc(s,   t) {
  gsub(/\\/, "\\\\", s)
  gsub(/"/, "\\\"", s)
  gsub(/\t/, "\\t", s)
  gsub(/\r/, "\\r", s)
  gsub(/\n/, "\\n", s)
  gsub(/[\001-\037]/, "", s)
  return s
}
BEGIN {
  split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", mon, " ")
  for (i = 1; i <= 12; i++) mmap[mon[i]] = sprintf("%02d", i)
}
'

AWK_ACCESS='
function nginx_iso(t,   d, mon, y, tm, tz) {
  d = substr(t, 1, 2)
  mon = mmap[substr(t, 4, 3)]
  y = substr(t, 8, 4)
  tm = substr(t, 13, 8)
  tz = substr(t, 22, 5)
  return y "-" mon "-" d "T" tm substr(tz, 1, 3) ":" substr(tz, 4, 2)
}
{
  re = "^([^ ]+) ([^ ]+) ([^ ]+) \\[([^]]+)\\] \"([^\"]*)\" ([0-9]{3}) ([0-9-]+) \"([^\"]*)\" \"([^\"]*)\"(.*)$"
  if (match($0, re, m)) {
    iso = nginx_iso(m[4])
    if (substr(iso, 1, 10) < cutoff) next
    bytes = (m[7] == "-") ? -1 : (m[7] + 0)
    printf "{\"source\":\"nginx\",\"kind\":\"access\",\"logfile\":\"%s\",\"ts\":\"%s\",\"remote_addr\":\"%s\",\"request\":\"%s\",\"status\":%d,\"bytes\":%d,\"referer\":\"%s\",\"user_agent\":\"%s\"}\n", jesc(file), iso, jesc(m[1]), jesc(m[5]), m[6] + 0, bytes, jesc(m[8]), jesc(m[9])
  } else {
    printf "{\"source\":\"nginx\",\"kind\":\"access\",\"logfile\":\"%s\",\"parse_error\":true,\"raw\":\"%s\"}\n", jesc(file), jesc($0)
  }
}
'

AWK_ERROR='
{
  re = "^([0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}) \\[([a-z]+)\\] (.*)$"
  if (match($0, re, m)) {
    date = m[1]
    gsub("/", "-", date)
    if (substr(date, 1, 10) < cutoff) next
    ts = date
    sub(" ", "T", ts)
    printf "{\"source\":\"nginx\",\"kind\":\"error\",\"logfile\":\"%s\",\"ts\":\"%s\",\"level\":\"%s\",\"message\":\"%s\"}\n", jesc(file), ts, jesc(m[2]), jesc(m[3])
  }
}
'

while IFS= read -r file; do
  [[ -z "$file" ]] && continue
  base="$(basename "$file")"
  is_access=0
  [[ "$base" == *access.log* ]] && is_access=1

  if [[ "$KIND" == "access" && "$is_access" -eq 0 ]]; then continue; fi
  if [[ "$KIND" == "error" && "$is_access" -eq 1 ]]; then continue; fi

  if [[ "$file" == *.gz ]]; then
    reader=(gzip -dc "$file")
  else
    reader=(cat "$file")
  fi

  if [[ "$is_access" -eq 1 ]]; then
    "${reader[@]}" | "$AWK_BIN" -v file="$base" -v cutoff="$cutoff" "$AWK_COMMON$AWK_ACCESS"
  else
    "${reader[@]}" | "$AWK_BIN" -v file="$base" -v cutoff="$cutoff" "$AWK_COMMON$AWK_ERROR"
  fi
done < <(
  if [[ "$KIND" == "access" ]]; then
    find "$LOG_DIR" -maxdepth 1 -type f -name '*access.log*' -print | sort
  elif [[ "$KIND" == "error" ]]; then
    find "$LOG_DIR" -maxdepth 1 -type f -name '*error.log*' -print | sort
  else
    find "$LOG_DIR" -maxdepth 1 -type f \( -name '*access.log*' -o -name '*error.log*' \) -print | sort
  fi
)
