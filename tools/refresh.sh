#!/usr/bin/env bash
# Orquesta la extraccion (con sudo), ingest al SQLite y build del dashboard.
# Uso: bash tools/refresh.sh        (DAYS=30 por defecto)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DAYS="${DAYS:-30}"
SUDO_CMD="${SUDO_CMD:-sudo}"
RAW_DIR="$ROOT/data/raw"
DB="$ROOT/data/activity.db"
OUT="$ROOT/dashboard/data.json"
NODE_FLAGS=(--disable-warning=ExperimentalWarning)
GEO="${GEO:-0}"
GEO_LIMIT="${GEO_LIMIT:-100}"
GEO_BUDGET="${GEO_BUDGET:-900}"
TOTAL=5
if [[ "$GEO" == "1" ]]; then
  TOTAL=6
fi

if ! [[ "$DAYS" =~ ^[0-9]+$ ]]; then
  echo "DAYS debe ser un numero entero >= 0" >&2
  exit 2
fi

mkdir -p "$RAW_DIR" "$ROOT/data" "$ROOT/dashboard"

if [[ "$(id -u)" -eq 0 ]]; then
  SUDO_CMD=""
fi

run_priv() {
  if [[ -n "$SUDO_CMD" ]]; then
    $SUDO_CMD "$@"
  else
    "$@"
  fi
}

echo "[1/$TOTAL] Extrayendo logs de nginx (ventana: ${DAYS} dias)..." >&2
run_priv bash "$ROOT/tools/extract-nginx.sh" --days "$DAYS" > "$RAW_DIR/nginx.ndjson"

echo "[2/$TOTAL] Extrayendo eventos de UFW..." >&2
run_priv bash "$ROOT/tools/extract-ufw.sh" --days "$DAYS" > "$RAW_DIR/ufw.ndjson"

echo "[3/$TOTAL] Extrayendo eventos de fail2ban..." >&2
run_priv bash "$ROOT/tools/extract-fail2ban.sh" --days "$DAYS" > "$RAW_DIR/fail2ban.ndjson"

echo "[4/$TOTAL] Capturando estado en vivo de fail2ban/UFW..." >&2
if run_priv bash "$ROOT/tools/collect-status.sh" > "$RAW_DIR/status.json"; then
  :
else
  echo "Aviso: no se pudo capturar el estado en vivo; se continua sin el." >&2
  rm -f "$RAW_DIR/status.json"
fi

if [[ "$GEO" == "1" ]]; then
  echo "[5/$TOTAL] Ingestando en SQLite..." >&2
  node "${NODE_FLAGS[@]}" "$ROOT/src/cli.ts" ingest --raw "$RAW_DIR" --db "$DB"

  echo "[6/$TOTAL] Geolocalizando origenes (limite ${GEO_LIMIT}, presupuesto diario ${GEO_BUDGET}) y generando dashboard..." >&2
  if ! node "${NODE_FLAGS[@]}" "$ROOT/src/cli.ts" geo --db "$DB" --limit "$GEO_LIMIT" --budget "$GEO_BUDGET" --env "$ROOT/.env"; then
    echo "Aviso: fallo la geolocalizacion; se genera el dashboard con la cache existente." >&2
  fi
  node "${NODE_FLAGS[@]}" "$ROOT/src/cli.ts" build --db "$DB" --out "$OUT"
else
  echo "[5/$TOTAL] Ingestando en SQLite y generando dashboard..." >&2
  node "${NODE_FLAGS[@]}" "$ROOT/src/cli.ts" ingest --raw "$RAW_DIR" --db "$DB"
  node "${NODE_FLAGS[@]}" "$ROOT/src/cli.ts" build --db "$DB" --out "$OUT"
fi

echo "Listo. Dashboard: $OUT" >&2
echo "Para verlo en local: node src/cli.ts serve (y tunel SSH al 127.0.0.1:8787)" >&2
