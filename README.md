# Firewall Activity Dashboard

Herramientas locales para analizar la actividad del firewall (`UFW` + `fail2ban`) y los logs de `nginx` de esta instancia, con un dashboard HTML **de solo lectura** generado a partir de los datos analizados.

El pipeline es híbrido:

- **Bash + gawk** para extraer y normalizar logs actuales y rotados (`.gz` incluidos) a NDJSON.
- **TypeScript / Node.js (sin dependencias npm)** para ingestar en SQLite, clasificar, correlacionar, geolocalizar (opcional) y exportar `dashboard/data.json`.
- **HTML/CSS/JS estático** para visualizar: sin frameworks, sin CDN, con gráficos SVG propios, mapa MapLibre local y servidor local solo en loopback.

## Arquitectura

```text
/var/log/nginx/*access.log*  ─┐
/var/log/nginx/*error.log*   ─┼─ tools/extract-*.sh ──> data/raw/*.ndjson ─┐
/var/log/ufw.log*            ─┤                                            │
/var/log/fail2ban.log*       ─┘                                            │
fail2ban-client / ufw status ─── tools/collect-status.sh ─> status.json ───┤
                                                                           ▼
                                              src/cli.ts ingest -> data/activity.db (SQLite)
                                                                           │
                              IPGEOLOCATION_KEY (.env) ─> src/cli.ts geo ──┤ (cache + uso diario)
                                                                           │
                                              src/cli.ts build  -> dashboard/data.json
                                                                           │
                                              dashboard/ + src/cli.ts serve -> 127.0.0.1:8787
```

## Requisitos

- Linux con `bash`, `gawk`, `gzip`, `find`, `date` (GNU) y `jq`.
- `sudo` para leer `/var/log/*` (en esta instancia `lucas` tiene sudo sin contraseña, pero no pertenece al grupo `adm`).
- Node.js **22.23+** (probado con v22.23.5): usa *type stripping* nativo para ejecutar `.ts` y `node:sqlite`. No requiere `npm install` ni `tsc`.
- `nginx`, `ufw`, `fail2ban-client` según las fuentes que se quieran analizar.

## Inicio rápido

```bash
# 1) Extrae logs (con sudo), ingesta y genera el dashboard (30 días por defecto)
bash tools/refresh.sh

# Ventana distinta:
DAYS=14 bash tools/refresh.sh

# Refresco + geolocalizacion de hasta 100 IPs nuevas (opcional, consume cuota de la API):
GEO=1 bash tools/refresh.sh

# O geolocalizar por separado tras un refresh:
npm run geo -- --limit 100
npm run build

# 2) Sirve el dashboard solo en localhost
node src/cli.ts serve
# o: npm run serve
```

Abrir en el navegador local mediante un túnel SSH:

```bash
ssh -L 8787:127.0.0.1:8787 usuario@servidor
# luego en tu máquina: http://127.0.0.1:8787/
```

> El servidor rechaza cualquier host que no sea `127.0.0.1`, `::1` o `localhost`. No exponer el dashboard en el puerto `8080` (abierto en UFW) ni en un vhost público sin autenticación.

## Uso manual (paso a paso)

Los extractores escriben NDJSON por stdout; la redirección la hace el shell del usuario, así que los archivos quedan con tu propiedad aunque los scripts se ejecuten con `sudo`.

```bash
mkdir -p data/raw

sudo bash tools/extract-nginx.sh --days 30 > data/raw/nginx.ndjson
sudo bash tools/extract-ufw.sh --days 30 > data/raw/ufw.ndjson
sudo bash tools/extract-fail2ban.sh --days 30 > data/raw/fail2ban.ndjson
sudo bash tools/collect-status.sh > data/raw/status.json

node src/cli.ts ingest --raw data/raw --db data/activity.db
node src/cli.ts geo --db data/activity.db --limit 100   # opcional; requiere .env
node src/cli.ts build --db data/activity.db --out dashboard/data.json

node src/cli.ts report --db data/activity.db   # resumen por consola
node src/cli.ts serve --host 127.0.0.1 --port 8787
```

También se puede usar `bash tools/analyze.sh` como atajo de `report`.

### Opciones de los extractores

| Script | Opciones | Fuente por defecto |
| --- | --- | --- |
| `tools/extract-nginx.sh` | `--days N`, `--log-dir DIR`, `--kind all\|access\|error` | `/var/log/nginx` (`*access.log*`, `*error.log*`) |
| `tools/extract-ufw.sh` | `--days N`, `--log-dir DIR` | `/var/log/ufw.log*` |
| `tools/extract-fail2ban.sh` | `--days N`, `--log-dir DIR` | `/var/log/fail2ban.log*` |
| `tools/collect-status.sh` | variables `FAIL2BAN_CLIENT`, `UFW_BIN` | `fail2ban-client status <jail>`, `ufw status verbose` |
| `tools/refresh.sh` | env `DAYS` (default 30), `GEO` (`1` para geolocalizar), `GEO_LIMIT` (100), `GEO_BUDGET` (900), `SUDO_CMD` | orquesta todo |

Los scripts de extracción soportan logs rotados (`access.log.1`, `access.log.2.gz`, etc.) y filtran por fecha de calendario local con `--days`. Se requiere `gawk` (por el `match()` con capturas); se puede sobreescribir con `AWK_BIN`.

## Datos y clasificación

### Tablas SQLite (`data/activity.db`)

- `nginx_access`: timestamp, IP remota, método, path, query, protocolo, estado, bytes, referer, user-agent, categorías, categoría primaria, flag de ataque.
- `nginx_errors`: timestamp, nivel, tipo de error, IP cliente, servidor, request, upstream, mensaje.
- `ufw_events`: timestamp, acción, interfaces, IP origen/destino, protocolo, puertos origen/destino.
- `fail2ban_events`: timestamp, componente, PID, nivel, jail, evento normalizado (`Ban`, `Unban`, `RestoreBan`, `Found`, `Ignore`, `AlreadyBanned`, `Other`), IP, mensaje.
- `status_snapshot`: último JSON de estado en vivo de fail2ban/UFW.
- `geo_cache`: resultado geográfico por IP (ciudad, región, país, coordenadas, ASN, zona horaria, fecha). La ingesta de logs **no** borra esta caché.
- `geo_usage`: créditos consumidos por día (UTC) para respetar la cuota local.
- La ingesta es idempotente: cada ejecución reemplaza el contenido de las tablas de logs.

### Criterios de análisis

- **Nginx (ataques/sondeos):** dotfiles (`.env`, `.git`, `.ssh`, …), archivos sensibles (`config.json`, backups, `.sql`), WordPress (`wp-*`, `xmlrpc.php`), rutas sensibles (`actuator`, `phpmyadmin`, `debug`, …), RCE conocidos (`phpunit`, `cgi-bin`, `eval-stdin.php`, …), path traversal, sondeos admin, user-agents de scanners y métodos inusuales. Además, cualquier respuesta `444` se considera intento descartado. Los bots conocidos (Googlebot, Bingbot, etc.) se etiquetan aparte y no cuentan como ataque.
- **UFW:** cada bloqueo se clasifica por puerto/servicio/protocolo (`remote-access`, `database`, `file-sharing`, `mail`, `web`, `dns`, `voip`, `iot`, `management`, `other`). Soporta IPv4, IPv6 y protocolos sin puerto (ICMP, GRE, SCTP).
- **Fail2ban:** estadísticas por jail (bans, unbans, `Restore Ban`, `Found`, `Ignore`, `AlreadyBanned`) y estado activo desde el snapshot de `fail2ban-client`.
- **Correlación por IP:** suma actividad de nginx, UFW y fail2ban, etiquetas combinadas (incluye `jail:<nombre>` y `cloudflare-edge`), primera/última actividad y ranking por riesgo/actividad.

### Geolocalización (opcional)

- La clave se lee de `IPGEOLOCATION_KEY` en `.env` (o variable de entorno); nunca se incluye en `data.json`, logs ni respuestas del servidor. `.env` está ignorado por git.
- `node src/cli.ts geo` (o `npm run geo -- --limit N`) consulta el endpoint individual de `ipgeolocation.io` usando `fields=location,asn` y cachea resultados en SQLite.
- **Alcance:** orígenes confirmados con ataques Nginx o bans de fail2ban, excluyendo IPs de Cloudflare edge, bots conocidos e IPs privadas/reservadas/documentación.
- **Cuota:** el plan gratuito permite 1.000 consultas/día (1 crédito por IP, reinicio 00:00 UTC). Por defecto se piden 100 IPs y el presupuesto local diario es 900 créditos. Las IPs ya cacheadas no se vuelven a consultar.
- Si se recibe `401`, `429`, error de red o `5xx`, el comando se detiene y conserva lo ya guardado. La API bulk es solo para planes pagos, por lo que se usa la consulta individual.
- Para ampliar la cobertura: ejecutar nuevamente `npm run geo -- --limit 900` (o `GEO=1 bash tools/refresh.sh`) en días sucesivos y después `npm run build`.

### Nota sobre Cloudflare

El servidor está detrás de Cloudflare y algunos vhosts usan `real_ip_header CF-Connecting-IP` (los logs de esos vhosts muestran el cliente real). En el log por defecto, las IPs dentro de los rangos de Cloudflare pueden ser nodos edge y no el cliente final. El dashboard las marca con la etiqueta `Cloudflare edge` y el mapa las excluye.

## Dashboard

`dashboard/index.html` + `styles.css` + `charts.js` + `app.js` + `data.json` (generado, ignorado por git) + `vendor/` (MapLibre GL JS y países de Natural Earth, incluidos localmente).

Incluye:

- **Mapa de ataques:** sección con MapLibre GL JS y mapa base local de países (sin tiles externos ni CDN). Ciudades de origen con marcadores por tamaño/color según actividad, popup con IPs principales y lista lateral de ciudades. Muestra cobertura (geolocalizadas/pendientes) y un estado vacío con el comando `npm run geo` si faltan datos. Clic en una IP abre su perfil.

- KPIs filtrables por rango de fechas: solicitudes, ataques, descartes 444, errores, bloqueos UFW, bans y baneos activos.
- Timeline diario con selector de métrica (Nginx solicitudes/ataques/errores, UFW bloqueos, Fail2ban bans/unbans).
- Mapa de calor día × hora (0–23) para Nginx, UFW o Fail2ban.
- **Nginx:** donut de clases HTTP, detalle de estados, categorías, métodos, top rutas y rutas de ataque, top IPs, user agents, ataques recientes y errores (tipo, servidores afectados, recientes).
- **UFW:** acciones, protocolos, categorías, top puertos, top IPs origen y bloqueos recientes.
- **Fail2ban:** tarjetas por jail con baneos activos, eventos por tipo, listas de IPs baneadas, top IPs sancionadas y eventos recientes.
- **Correlación de IPs:** tabla filtrable por IP/etiqueta con ubicación (si está geolocalizada); clic en cualquier IP (o búsqueda global) abre un perfil combinado con primera/última actividad, ciudad/país y ASN.
- Filtro por fuente (`Todas`, `Nginx`, `UFW`, `Fail2ban`) y rango de fechas. El rango afecta KPIs, timeline y heatmap; los rankings muestran el periodo completo (indicado en la interfaz).
- Sin formularios ni métodos de escritura: el servidor solo responde `GET`/`HEAD` y aplica CSP, `X-Frame-Options: DENY` y `nosniff`.

## Tests

```bash
npm test
# equivale a: node --disable-warning=ExperimentalWarning --test tests/*.test.ts
```

Los tests usan `node:test`, fixtures reducidos en `tests/fixtures/` y cubren:

- Parsers y clasificación (`tests/classify.test.ts`).
- Extractores Bash con logs actuales, rotados `.gz`, IPv6 y cutoff (`tests/extractors.test.ts`).
- Pipeline completo extracción → ingest → agregación, idempotencia y restricción loopback del servidor (`tests/pipeline.test.ts`).
- Geolocalización con `fetch` simulado: `.env`, filtros de IPs públicas/Cloudflare/bots, caché, presupuesto diario, reingesta y corte ante `429`/errores, sin consumir cuota real (`tests/geo.test.ts`).

## Estructura del proyecto

```text
firewall-activity-dashboard/
├── tools/
│   ├── extract-nginx.sh
│   ├── extract-ufw.sh
│   ├── extract-fail2ban.sh
│   ├── collect-status.sh
│   ├── refresh.sh
│   └── analyze.sh
├── src/
│   ├── cli.ts
│   ├── ingest.ts
│   ├── classify.ts
│   ├── aggregate.ts
│   ├── geo.ts
│   ├── serve.ts
│   ├── types.ts
│   └── util.ts
├── dashboard/
│   ├── index.html
│   ├── styles.css
│   ├── charts.js
│   ├── app.js
│   ├── vendor/
│   │   ├── maplibre/      # MapLibre GL JS 5.24 (local)
│   │   └── geo/           # countries.geojson (Natural Earth)
│   └── data.json          # generado
├── tests/
│   ├── classify.test.ts
│   ├── extractors.test.ts
│   ├── geo.test.ts
│   ├── pipeline.test.ts
│   └── fixtures/
├── data/                  # generado (raw + activity.db), ignorado por git
├── package.json
└── README.md
```

## Troubleshooting

- **`Permission denied` al leer logs:** ejecutar los extractores con `sudo` o con un usuario del grupo `adm`. `bash tools/refresh.sh` lo hace automáticamente.
- **`jq` o `gawk` faltantes:** instalar con `sudo apt install jq gawk` (en esta instancia ya están).
- **`node:sqlite` muestra warning experimental:** se suprime con `--disable-warning=ExperimentalWarning` en scripts npm y en `refresh.sh`.
- **`data.json` no carga abriendo `index.html` con `file://`:** usar `node src/cli.ts serve` (fetch de `data.json` requiere HTTP local).
- **Sin snapshot de fail2ban:** ejecutar `sudo bash tools/collect-status.sh > data/raw/status.json` y regenerar con `node src/cli.ts ingest && node src/cli.ts build`.
- **Mapa sin marcadores:** ejecutar `npm run geo -- --limit 100` (requiere `IPGEOLOCATION_KEY` en `.env`) y luego `npm run build`; verificar cobertura en la sección Mapa de ataques.
- **`401`/`429` de ipgeolocation.io:** `401` indica clave inválida/no autorizada; `429` indica cuota diaria agotada (reinicia 00:00 UTC). La caché existente se conserva.
- **Atribución del mapa:** MapLibre GL JS (BSD-3-Clause) y límites de países de Natural Earth (dominio público), empaquetados en `dashboard/vendor/`.
