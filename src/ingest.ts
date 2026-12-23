import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { DatabaseSync } from 'node:sqlite';
import {
  classifyNginxRequest,
  classifyUfwPort,
  parseFail2banMessage,
  parseNginxError,
  parseRequestLine,
} from './classify.ts';
import type { StatusSnapshot } from './types.ts';
import { ensureParent, readJsonFile } from './util.ts';
import { ensureGeoSchema } from './geo.ts';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS nginx_access (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  ts_ms INTEGER NOT NULL,
  logfile TEXT NOT NULL,
  remote_addr TEXT NOT NULL,
  method TEXT NOT NULL,
  path TEXT NOT NULL,
  query TEXT NOT NULL,
  protocol TEXT NOT NULL,
  status INTEGER NOT NULL,
  bytes INTEGER NOT NULL,
  referer TEXT NOT NULL,
  user_agent TEXT NOT NULL,
  categories TEXT NOT NULL,
  primary_category TEXT,
  is_attack INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_na_ts ON nginx_access(ts_ms);
CREATE INDEX IF NOT EXISTS idx_na_ip ON nginx_access(remote_addr);
CREATE INDEX IF NOT EXISTS idx_na_attack ON nginx_access(is_attack);

CREATE TABLE IF NOT EXISTS nginx_errors (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  ts_ms INTEGER NOT NULL,
  logfile TEXT NOT NULL,
  level TEXT NOT NULL,
  error_type TEXT NOT NULL,
  client_ip TEXT,
  server_name TEXT,
  request TEXT,
  upstream TEXT,
  message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ne_ts ON nginx_errors(ts_ms);
CREATE INDEX IF NOT EXISTS idx_ne_ip ON nginx_errors(client_ip);

CREATE TABLE IF NOT EXISTS ufw_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  ts_ms INTEGER NOT NULL,
  logfile TEXT NOT NULL,
  action TEXT NOT NULL,
  in_iface TEXT NOT NULL,
  out_iface TEXT NOT NULL,
  src TEXT NOT NULL,
  dst TEXT NOT NULL,
  proto TEXT NOT NULL,
  spt INTEGER,
  dpt INTEGER
);
CREATE INDEX IF NOT EXISTS idx_ufw_ts ON ufw_events(ts_ms);
CREATE INDEX IF NOT EXISTS idx_ufw_src ON ufw_events(src);
CREATE INDEX IF NOT EXISTS idx_ufw_dpt ON ufw_events(dpt);

CREATE TABLE IF NOT EXISTS fail2ban_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  ts_ms INTEGER NOT NULL,
  logfile TEXT NOT NULL,
  component TEXT NOT NULL,
  pid INTEGER,
  level TEXT NOT NULL,
  jail TEXT,
  event TEXT NOT NULL,
  ip TEXT,
  message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f2b_ts ON fail2ban_events(ts_ms);
CREATE INDEX IF NOT EXISTS idx_f2b_ip ON fail2ban_events(ip);
CREATE INDEX IF NOT EXISTS idx_f2b_jail ON fail2ban_events(jail);
CREATE INDEX IF NOT EXISTS idx_f2b_event ON fail2ban_events(event);

CREATE TABLE IF NOT EXISTS status_snapshot (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  collected_at TEXT NOT NULL,
  payload TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
`;

async function* readNdjson(file: string): AsyncGenerator<any> {
  if (!fs.existsSync(file)) return;
  const rl = readline.createInterface({
    input: fs.createReadStream(file, 'utf8'),
    crlfDelay: Infinity,
  });
  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      yield JSON.parse(trimmed);
    } catch {
      yield { parse_error: true };
    }
  }
}

function parseTs(ts: unknown): number | null {
  if (typeof ts !== 'string' || !ts) return null;
  const ms = Date.parse(ts);
  return Number.isFinite(ms) ? ms : null;
}

function toNullablePort(value: unknown): number | null {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? Math.trunc(n) : null;
}

export interface IngestSummary {
  dbPath: string;
  rawDir: string;
  nginxAccess: number;
  nginxErrors: number;
  ufwEvents: number;
  fail2banEvents: number;
  statusLoaded: boolean;
  skipped: number;
  fail2banByEvent: Record<string, number>;
}

export async function ingestAll(rawDir: string, dbPath: string): Promise<IngestSummary> {
  ensureParent(dbPath);
  const db = new DatabaseSync(dbPath);
  db.exec(SCHEMA);
  ensureGeoSchema(db);

  const summary: IngestSummary = {
    dbPath,
    rawDir,
    nginxAccess: 0,
    nginxErrors: 0,
    ufwEvents: 0,
    fail2banEvents: 0,
    statusLoaded: false,
    skipped: 0,
    fail2banByEvent: {},
  };

  const insAccess = db.prepare(
    `INSERT INTO nginx_access
      (ts, ts_ms, logfile, remote_addr, method, path, query, protocol, status, bytes, referer, user_agent, categories, primary_category, is_attack)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const insError = db.prepare(
    `INSERT INTO nginx_errors
      (ts, ts_ms, logfile, level, error_type, client_ip, server_name, request, upstream, message)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const insUfw = db.prepare(
    `INSERT INTO ufw_events
      (ts, ts_ms, logfile, action, in_iface, out_iface, src, dst, proto, spt, dpt)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const insF2b = db.prepare(
    `INSERT INTO fail2ban_events
      (ts, ts_ms, logfile, component, pid, level, jail, event, ip, message)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );

  db.exec('BEGIN');
  try {
    for (const table of ['nginx_access', 'nginx_errors', 'ufw_events', 'fail2ban_events', 'status_snapshot', 'meta']) {
      db.exec(`DELETE FROM ${table}`);
    }

    // --- nginx ---
    const nginxFile = path.join(rawDir, 'nginx.ndjson');
    for await (const row of readNdjson(nginxFile)) {
      if (row.parse_error || !row.kind) {
        summary.skipped++;
        continue;
      }
      const tsMs = parseTs(row.ts);
      if (tsMs === null) {
        summary.skipped++;
        continue;
      }
      const logfile = String(row.logfile ?? '');

      if (row.kind === 'access') {
        if (!row.remote_addr || !row.request) {
          summary.skipped++;
          continue;
        }
        const parsed = parseRequestLine(String(row.request));
        const status = Number(row.status);
        const bytes = Number.isFinite(Number(row.bytes)) ? Number(row.bytes) : -1;
        const ua = String(row.user_agent ?? '');
        const cls = classifyNginxRequest({
          method: parsed.method,
          path: parsed.path,
          query: parsed.query,
          status,
          userAgent: ua,
          remoteAddr: String(row.remote_addr),
        });
        insAccess.run(
          row.ts,
          tsMs,
          logfile,
          String(row.remote_addr),
          parsed.method,
          parsed.path,
          parsed.query,
          parsed.protocol,
          Number.isFinite(status) ? status : 0,
          bytes,
          String(row.referer ?? ''),
          ua,
          cls.categories.join(','),
          cls.primary,
          cls.isAttack ? 1 : 0
        );
        summary.nginxAccess++;
      } else if (row.kind === 'error') {
        if (!row.message) {
          summary.skipped++;
          continue;
        }
        const info = parseNginxError(String(row.message));
        insError.run(
          row.ts,
          tsMs,
          logfile,
          String(row.level ?? 'error'),
          info.type,
          info.clientIp,
          info.serverName,
          info.request,
          info.upstream,
          String(row.message)
        );
        summary.nginxErrors++;
      } else {
        summary.skipped++;
      }
    }

    // --- ufw ---
    const ufwFile = path.join(rawDir, 'ufw.ndjson');
    for await (const row of readNdjson(ufwFile)) {
      const tsMs = parseTs(row.ts);
      if (tsMs === null || !row.src || !row.action) {
        summary.skipped++;
        continue;
      }
      const dpt = toNullablePort(row.dpt);
      const spt = toNullablePort(row.spt);
      insUfw.run(
        row.ts,
        tsMs,
        String(row.logfile ?? ''),
        String(row.action),
        String(row.in_iface ?? ''),
        String(row.out_iface ?? ''),
        String(row.src),
        String(row.dst ?? ''),
        String(row.proto ?? '').toUpperCase(),
        spt,
        dpt
      );
      summary.ufwEvents++;
    }

    // --- fail2ban ---
    const f2bFile = path.join(rawDir, 'fail2ban.ndjson');
    for await (const row of readNdjson(f2bFile)) {
      const tsMs = parseTs(row.ts);
      if (tsMs === null || !row.message) {
        summary.skipped++;
        continue;
      }
      const info = parseFail2banMessage(String(row.message));
      const pid = Number(row.pid);
      insF2b.run(
        row.ts,
        tsMs,
        String(row.logfile ?? ''),
        String(row.component ?? ''),
        Number.isFinite(pid) && pid > 0 ? pid : null,
        String(row.level ?? 'INFO'),
        info.jail,
        info.event,
        info.ip,
        String(row.message)
      );
      summary.fail2banEvents++;
      const key = `${info.jail ?? 'server'}:${info.event}`;
      summary.fail2banByEvent[key] = (summary.fail2banByEvent[key] ?? 0) + 1;
    }

    // --- estado en vivo (opcional) ---
    const status = readJsonFile<StatusSnapshot>(path.join(rawDir, 'status.json'));
    if (status && typeof status.collectedAt === 'string') {
      db.prepare('INSERT OR REPLACE INTO status_snapshot (id, collected_at, payload) VALUES (1, ?, ?)').run(
        status.collectedAt,
        JSON.stringify(status)
      );
      summary.statusLoaded = true;
    }

    const now = new Date().toISOString();
    const counts = {
      nginxAccess: summary.nginxAccess,
      nginxErrors: summary.nginxErrors,
      ufwEvents: summary.ufwEvents,
      fail2banEvents: summary.fail2banEvents,
      skipped: summary.skipped,
    };
    const insMeta = db.prepare('INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)');
    insMeta.run('ingested_at', now);
    insMeta.run('raw_dir', rawDir);
    insMeta.run('counts', JSON.stringify(counts));
    if (status) insMeta.run('status_collected_at', status.collectedAt);

    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    db.close();
    throw err;
  }

  db.close();
  return summary;
}
