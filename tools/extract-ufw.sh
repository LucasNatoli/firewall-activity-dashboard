#!/usr/bin/env bash
# Extrae eventos de bloqueo/permiso de UFW (/var/log/ufw.log*) a NDJSON normalizado.
# Uso: sudo bash tools/extract-ufw.sh [--days 30] [--log-dir /var/log]
set -euo pipefail

DAYS=30
LOG_DIR="${UFW_LOG_DIR:-/var/log}"

usage() {
  cat <<'EOF'
Uso: extract-ufw.sh [opciones]
  --days N        Ventana en dias hacia atras (default: 30)
  --log-dir DIR   Directorio que contiene ufw.log* (default: /var/log)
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

AWK_UFW='
function jesc(s) {
  gsub(/\\/, "\\\\", s)
  gsub(/"/, "\\\"", s)
  gsub(/\t/, "\\t", s)
  gsub(/\r/, "\\r", s)
  gsub(/\n/, "\\n", s)
  return s
}
{
  ts = $1
  if (substr(ts, 1, 10) < cutoff) next
  if (!match($0, /\[UFW ([A-Z]+)\]/, am)) next
  action = am[1]

  delete f
  for (i = 2; i <= NF; i++) {
    eq = index($i, "=")
    if (eq > 0) {
      k = substr($i, 1, eq - 1)
      f[k] = substr($i, eq + 1)
    }
  }

  spt = (f["SPT"] ~ /^[0-9]+$/) ? f["SPT"] + 0 : 0
  dpt = (f["DPT"] ~ /^[0-9]+$/) ? f["DPT"] + 0 : 0
  len = (f["LEN"] ~ /^[0-9]+$/) ? f["LEN"] + 0 : 0
  ttl = (f["TTL"] ~ /^[0-9]+$/) ? f["TTL"] + 0 : 0

  printf "{\"source\":\"ufw\",\"logfile\":\"%s\",\"ts\":\"%s\",\"action\":\"%s\",\"in_iface\":\"%s\",\"out_iface\":\"%s\",\"src\":\"%s\",\"dst\":\"%s\",\"proto\":\"%s\",\"spt\":%d,\"dpt\":%d,\"len\":%d,\"ttl\":%d}\n", jesc(file), jesc(ts), jesc(action), jesc(f["IN"]), jesc(f["OUT"]), jesc(f["SRC"]), jesc(f["DST"]), jesc(f["PROTO"]), spt, dpt, len, ttl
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
  "${reader[@]}" | "$AWK_BIN" -v file="$base" -v cutoff="$cutoff" "$AWK_UFW"
done < <(find "$LOG_DIR" -maxdepth 1 -type f -name 'ufw.log*' -print | sort)
