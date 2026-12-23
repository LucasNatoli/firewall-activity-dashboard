import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { aggregateDatabase } from './aggregate.ts';
import { ingestAll } from './ingest.ts';
import { DEFAULT_GEO_DAILY_BUDGET, DEFAULT_GEO_LIMIT, geoEnrichDatabase } from './geo.ts';
import { startServer } from './serve.ts';
import type { AggregateResult } from './aggregate.ts';
import { argNumber, argString, ensureParent, parseArgs } from './util.ts';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const fmt = new Intl.NumberFormat('es-AR');

function resolveFromCwd(p: string): string {
  return path.isAbsolute(p) ? p : path.resolve(process.cwd(), p);
}

function openExistingDb(dbPath: string): DatabaseSync {
  if (!fs.existsSync(dbPath)) {
    throw new Error(
      `No existe la base ${dbPath}. Ejecute primero: bash tools/refresh.sh (o node src/cli.ts ingest)`
    );
  }
  return new DatabaseSync(dbPath);
}

function printReport(data: AggregateResult): void {
  const k = data.kpis;
  const m = data.meta;
  console.log('=== Actividad firewall + nginx (solo lectura) ===');
  console.log(`Periodo: ${m.firstEvent ?? '-'} -> ${m.lastEvent ?? '-'} (${m.days} dias)`);
  console.log(`Generado: ${m.generatedAt}`);
  console.log('');
  console.log('--- Nginx ---');
  console.log(`  Requests:            ${fmt.format(k.nginxRequests)} (${fmt.format(k.nginxUniqueIps)} IPs unicas)`);
  console.log(`  Solicitudes ataque:  ${fmt.format(k.nginxAttackRequests)} (${k.nginxAttackRate}%)`);
  console.log(`  Estados 4xx/5xx/444: ${fmt.format(k.nginx4xx)} / ${fmt.format(k.nginx5xx)} / ${fmt.format(k.nginx444)}`);
  console.log(`  Lineas de error:     ${fmt.format(k.nginxErrors)}`);
  const cats = data.nginx.categories
    .slice(0, 5)
    .map((c: any) => `${c.category}=${fmt.format(c.count)}`)
    .join(', ');
  if (cats) console.log(`  Categorias top:      ${cats}`);
  console.log('');
  console.log('--- UFW ---');
  console.log(`  Bloqueos:            ${fmt.format(k.ufwBlocks)} (${fmt.format(k.ufwUniqueIps)} IPs origen)`);
  const ports = data.ufw.topPorts
    .slice(0, 6)
    .map((p: any) => `${p.port}/${p.service}=${fmt.format(p.count)}`)
    .join(', ');
  if (ports) console.log(`  Puertos top:         ${ports}`);
  console.log('');
  console.log('--- Fail2ban ---');
  console.log(`  Bans / Unbans:       ${fmt.format(k.fail2banBans)} / ${fmt.format(k.fail2banUnbans)} (restore: ${fmt.format(k.fail2banRestoreBans)})`);
  console.log(`  Baneos activos:      ${k.fail2banActiveBans === null ? 'sin snapshot de estado' : fmt.format(k.fail2banActiveBans)}`);
  for (const j of data.fail2ban.jails.filter((x: any) => (x.currentlyBanned ?? 0) > 0 || x.bans > 0)) {
    console.log(
      `    ${j.jail.padEnd(22)} activos=${String(j.currentlyBanned ?? '-').padStart(3)}  bans=${String(j.bans).padStart(4)}  unbans=${j.unbans}`
    );
  }
  console.log('');
  console.log('--- Top IPs correlacionadas ---');
  for (const ip of data.correlation.topIps.slice(0, 10)) {
    console.log(
      `  ${ip.ip.padEnd(40)} nginx=${String(ip.nginxRequests).padStart(5)} atk=${String(ip.nginxAttacks).padStart(5)} ufw=${String(ip.ufwBlocks).padStart(6)} f2bBans=${String(ip.fail2banBans).padStart(3)} ${ip.tags.slice(0, 4).join(',')}`
    );
  }
  console.log('');
  console.log(`Nota: ${m.note}`);
  const g = data.geo;
  if (g) {
    const cov = g.coverage;
    console.log('');
    console.log('--- Geolocalizacion ---');
    console.log(
      `  Origenes confirmados: ${fmt.format(cov.totalAttackers)} (geolocalizados: ${fmt.format(cov.geolocated)}, pendientes: ${fmt.format(cov.pending)})`
    );
    if (g.usage) {
      console.log(`  Uso API ${g.usage.day}: ${fmt.format(g.usage.used)} creditos`);
    }
    const topCities = (g.cities || [])
      .slice(0, 5)
      .map((c: any) => `${c.city || c.country || '?'} (${c.ips})`)
      .join(', ');
    if (topCities) console.log(`  Ciudades top:        ${topCities}`);
  }
}

function printHelp(): void {
  console.log(`Uso: node src/cli.ts <comando> [opciones]

Comandos:
  ingest   --raw DIR (data/raw) --db FILE (data/activity.db)
           Lee NDJSON de nginx/ufw/fail2ban + status.json y llena SQLite.
  build    --db FILE --out FILE (dashboard/data.json)
           Agrega, clasifica y exporta los datos del dashboard.
  report   --db FILE
           Imprime un resumen por consola.
  geo      --db FILE --limit N (100) --budget N (900) --env FILE (.env)
           Geolocaliza origenes confirmados de ataque via ipgeolocation.io,
           con cache SQLite y presupuesto diario local. Consume 1 credito/IP.
  serve    --dir DIR (dashboard) --host 127.0.0.1 --port 8787
           Sirve el dashboard readonly solo en loopback.

Flujo completo:
  sudo bash tools/extract-nginx.sh --days 30 > data/raw/nginx.ndjson
  sudo bash tools/extract-ufw.sh --days 30 > data/raw/ufw.ndjson
  sudo bash tools/extract-fail2ban.sh --days 30 > data/raw/fail2ban.ndjson
  sudo bash tools/collect-status.sh > data/raw/status.json
  node src/cli.ts ingest && node src/cli.ts geo --limit 100 && node src/cli.ts build && node src/cli.ts serve
O simplemente: bash tools/refresh.sh (geolocaliza solo si GEO=1)`);
}

async function main(): Promise<void> {
  const [command, ...rest] = process.argv.slice(2);
  const args = parseArgs(rest);

  if (!command || command === 'help' || command === '--help' || command === '-h') {
    printHelp();
    return;
  }

  if (command === 'ingest') {
    const rawDir = resolveFromCwd(argString(args, 'raw', path.join(ROOT, 'data/raw')));
    const dbPath = resolveFromCwd(argString(args, 'db', path.join(ROOT, 'data/activity.db')));
    const summary = await ingestAll(rawDir, dbPath);
    console.log(`Ingesta completada -> ${summary.dbPath}`);
    console.log(`  nginx access:    ${fmt.format(summary.nginxAccess)}`);
    console.log(`  nginx errors:    ${fmt.format(summary.nginxErrors)}`);
    console.log(`  ufw eventos:     ${fmt.format(summary.ufwEvents)}`);
    console.log(`  fail2ban lineas: ${fmt.format(summary.fail2banEvents)}`);
    console.log(`  estado en vivo:  ${summary.statusLoaded ? 'si' : 'no'}`);
    console.log(`  lineas omitidas: ${fmt.format(summary.skipped)}`);
    return;
  }

  if (command === 'build') {
    const dbPath = resolveFromCwd(argString(args, 'db', path.join(ROOT, 'data/activity.db')));
    const outPath = resolveFromCwd(argString(args, 'out', path.join(ROOT, 'dashboard/data.json')));
    const db = openExistingDb(dbPath);
    try {
      const data = aggregateDatabase(db);
      ensureParent(outPath);
      fs.writeFileSync(outPath, JSON.stringify(data) + '\n', 'utf8');
      const size = fs.statSync(outPath).size;
      console.log(`Dashboard generado: ${outPath} (${(size / 1024 / 1024).toFixed(2)} MB)`);
      console.log(`  Periodo: ${data.meta.firstEvent ?? '-'} -> ${data.meta.lastEvent ?? '-'}`);
      console.log(`  IPs en directorio: ${fmt.format(data.correlation.ipDirectory.length)}`);
    } finally {
      db.close();
    }
    return;
  }

  if (command === 'report') {
    const dbPath = resolveFromCwd(argString(args, 'db', path.join(ROOT, 'data/activity.db')));
    const db = openExistingDb(dbPath);
    try {
      const data = aggregateDatabase(db);
      printReport(data);
    } finally {
      db.close();
    }
    return;
  }

  if (command === 'geo') {
    const dbPath = resolveFromCwd(argString(args, 'db', path.join(ROOT, 'data/activity.db')));
    const envFile = resolveFromCwd(argString(args, 'env', path.join(ROOT, '.env')));
    const limit = Math.max(0, Math.trunc(argNumber(args, 'limit', DEFAULT_GEO_LIMIT)));
    const budget = Math.max(1, Math.trunc(argNumber(args, 'budget', DEFAULT_GEO_DAILY_BUDGET)));
    const delayMs = Math.max(0, Math.trunc(argNumber(args, 'delay', 0)));
    const db = openExistingDb(dbPath);
    try {
      console.log(
        `Geolocalizando origenes confirmados (limite: ${fmt.format(limit)}, presupuesto diario local: ${fmt.format(budget)})...`
      );
      const summary = await geoEnrichDatabase(db, {
        limit,
        budget,
        delayMs,
        envFile,
        onProgress: (info) => {
          if (info.status === 'ok') {
            console.log(`  [${info.index}/${info.total}] ${info.ip} -> ok`);
          } else {
            console.log(`  [${info.index}/${info.total}] ${info.ip} -> error: ${info.message ?? 'desconocido'}`);
          }
        },
      });
      console.log('');
      console.log('Geolocalizacion finalizada');
      console.log(`  Origenes confirmados: ${fmt.format(summary.totalAttackers)}`);
      console.log(`  Ya en cache:          ${fmt.format(summary.alreadyCached)}`);
      console.log(`  Consultados ahora:    ${fmt.format(summary.requested)} (ok: ${fmt.format(summary.cachedNow)}, error: ${fmt.format(summary.failed)})`);
      console.log(`  Pendientes:           ${fmt.format(summary.remainingPending)}`);
      console.log(
        `  Uso local ${summary.budgetDay}:    ${fmt.format(summary.budgetUsed)} / ${fmt.format(summary.budget)} creditos`
      );
      if (summary.budgetExhausted) {
        console.log('  Aviso: presupuesto diario local alcanzado; reintentar manana (la cuota de la API reinicia a las 00:00 UTC).');
      }
      if (summary.apiError) {
        console.error(`  Aviso API: ${summary.apiError}`);
        process.exitCode = 1;
      }
      console.log('  Siguiente paso: node src/cli.ts build (o npm run build)');
    } finally {
      db.close();
    }
    return;
  }

  if (command === 'serve') {
    const dir = resolveFromCwd(argString(args, 'dir', path.join(ROOT, 'dashboard')));
    const host = argString(args, 'host', '127.0.0.1');
    const port = argNumber(args, 'port', 8787);
    await startServer({ dir, host, port });
    return;
  }

  console.error(`Comando desconocido: ${command}`);
  printHelp();
  process.exitCode = 2;
}

main().catch((err) => {
  console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
});
