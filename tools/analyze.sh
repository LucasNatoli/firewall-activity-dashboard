#!/usr/bin/env bash
# Resumen rapido por linea de comandos a partir de la base SQLite generada.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec node --disable-warning=ExperimentalWarning "$ROOT/src/cli.ts" report "$@"
