import fs from 'node:fs';
import type { DatabaseSync } from 'node:sqlite';
import { isCloudflareIp, isPublicIp } from './classify.ts';
import { aggregateDatabase } from './aggregate.ts';

export const GEO_API_URL = 'https://api.ipgeolocation.io/v3/ipgeo';
export const DEFAULT_GEO_LIMIT = 100;
export const DEFAULT_GEO_DAILY_BUDGET = 900;

export const GEO_SCHEMA = `
CREATE TABLE IF NOT EXISTS geo_cache (
  ip TEXT PRIMARY KEY,
  city TEXT NOT NULL,
  region TEXT NOT NULL,
  country_code TEXT NOT NULL,
  country_name TEXT NOT NULL,
  continent_code TEXT NOT NULL,
  latitude REAL,
  longitude REAL,
  timezone TEXT NOT NULL,
  asn_number TEXT NOT NULL,
  asn_org TEXT NOT NULL,
  fetched_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS geo_usage (
  day TEXT PRIMARY KEY,
  used INTEGER NOT NULL
);
`;

export interface GeoLocation {
  city: string;
  region: string;
  countryCode: string;
  countryName: string;
  continentCode: string;
  latitude: number | null;
  longitude: number | null;
  timezone: string;
  asnNumber: string;
  asnOrg: string;
  fetchedAt: string;
}

export interface GeoCacheEntry extends GeoLocation {
  ip: string;
}

export interface GeoRequestResult {
  status: number;
  location?: GeoLocation;
  message?: string;
  credits?: number;
}

export interface GeoEnrichOptions {
  limit?: number;
  budget?: number;
  envFile?: string;
  apiKey?: string;
  fetcher?: typeof fetch;
  delayMs?: number;
  now?: () => Date;
  onProgress?: (info: { index: number; total: number; ip: string; status: string; message?: string }) => void;
}

export interface GeoEnrichSummary {
  totalAttackers: number;
  alreadyCached: number;
  pendingBefore: number;
  requested: number;
  cachedNow: number;
  failed: number;
  remainingPending: number;
  apiError: string | null;
  budgetDay: string;
  budgetUsed: number;
  budget: number;
  budgetExhausted: boolean;
  cachedWithCoords: number;
}

export function ensureGeoSchema(db: DatabaseSync): void {
  db.exec(GEO_SCHEMA);
}

/** Parser minimo de .env (KEY=VALUE), sin dependencias ni expansion. */
export function parseDotEnv(content: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const rawLine of content.split(/\r?\n/)) {
    let line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    if (line.startsWith('export ')) line = line.slice(7).trimStart();
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    let value = line.slice(eq + 1).trim();
    if (
      value.length >= 2 &&
      ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'")))
    ) {
      value = value.slice(1, -1);
    } else {
      const hash = value.indexOf(' #');
      if (hash !== -1) value = value.slice(0, hash).trim();
    }
    out[key] = value;
  }
  return out;
}

export function loadGeoApiKey(envFile?: string): string | null {
  const fromEnv = process.env.IPGEOLOCATION_KEY?.trim();
  if (fromEnv) return fromEnv;
  if (!envFile) return null;
  try {
    if (!fs.existsSync(envFile)) return null;
    const parsed = parseDotEnv(fs.readFileSync(envFile, 'utf8'));
    const value = parsed.IPGEOLOCATION_KEY?.trim();
    return value || null;
  } catch {
    return null;
  }
}

export { isPublicIp };

function attackerScore(p: any): number {
  return (
    (Number(p.fail2banBans) || 0) * 10000 +
    (Number(p.nginxAttacks) || 0) * 100 +
    (Number(p.fail2banEvents) || 0) * 10 +
    (Number(p.nginxErrors) || 0) * 5 +
    (Number(p.ufwBlocks) || 0) * 0.05 +
    (Number(p.nginxRequests) || 0) * 0.02
  );
}

/**
 * Origenes confirmados de ataque: ataques Nginx o bans de fail2ban.
 * Excluye Cloudflare edge, bots conocidos e IPs no publicas.
 */
export function selectGeoAttackers(ipDirectory: any[]): any[] {
  return ipDirectory
    .filter((p) => {
      if (!p || typeof p.ip !== 'string') return false;
      const confirmed = (Number(p.nginxAttacks) || 0) > 0 || (Number(p.fail2banBans) || 0) > 0;
      if (!confirmed) return false;
      if (p.isCloudflareEdge || isCloudflareIp(p.ip)) return false;
      if (Array.isArray(p.tags) && p.tags.includes('bot')) return false;
      return isPublicIp(p.ip);
    })
    .slice()
    .sort((a, b) => attackerScore(b) - attackerScore(a) || String(a.ip).localeCompare(String(b.ip)));
}

function redact(text: string, secret: string): string {
  if (!secret) return text;
  return text.split(secret).join('[oculta]');
}

export async function requestGeoLocation(
  ip: string,
  apiKey: string,
  fetcher: typeof fetch = fetch
): Promise<GeoRequestResult> {
  const params = new URLSearchParams({
    apiKey,
    ip,
    fields: 'location,asn',
  });
  const url = `${GEO_API_URL}?${params.toString()}`;

  let res: Response;
  try {
    res = await fetcher(url, { headers: { Accept: 'application/json' } });
  } catch {
    return { status: 0, message: 'Error de red al consultar ipgeolocation.io' };
  }

  if (!res.ok) {
    const map: Record<number, string> = {
      401: 'API key de ipgeolocation.io invalida o no autorizada (HTTP 401)',
      403: 'Acceso denegado por ipgeolocation.io (HTTP 403)',
      429: 'Cuota diaria de ipgeolocation.io agotada (HTTP 429)',
    };
    let detail = map[res.status];
    if (!detail) {
      let suffix = '';
      try {
        const body: any = await res.json();
        if (body && typeof body.message === 'string') suffix = `: ${body.message.slice(0, 160)}`;
      } catch {
        // sin cuerpo JSON
      }
      detail = `ipgeolocation.io respondio HTTP ${res.status}${suffix}`;
    }
    return { status: res.status, message: redact(detail, apiKey) };
  }

  let body: any;
  try {
    body = await res.json();
  } catch {
    return { status: res.status, message: 'Respuesta invalida de ipgeolocation.io (JSON ilegible)', credits: 0 };
  }
  if (!body || typeof body !== 'object' || (typeof body.message === 'string' && !body.location)) {
    const msg =
      body && typeof body.message === 'string'
        ? `ipgeolocation.io devolvio un mensaje: ${body.message.slice(0, 160)}`
        : 'Respuesta vacia de ipgeolocation.io';
    return { status: res.status, message: redact(msg, apiKey), credits: 0 };
  }

  const loc = body.location && typeof body.location === 'object' ? body.location : {};
  const lat = Number(loc.latitude);
  const lon = Number(loc.longitude);
  const latitude = Number.isFinite(lat) && Math.abs(lat) <= 90 ? lat : null;
  const longitude = Number.isFinite(lon) && Math.abs(lon) <= 180 ? lon : null;
  const charged = Number(res.headers?.get?.('x-credits-charged'));
  const credits = Number.isFinite(charged) && charged > 0 ? charged : 1;

  return {
    status: res.status,
    credits,
    location: {
      city: String(loc.city ?? '').trim(),
      region: String(loc.state_prov ?? loc.district ?? '').trim(),
      countryCode: String(loc.country_code2 ?? '').trim().toUpperCase(),
      countryName: String(loc.country_name ?? '').trim(),
      continentCode: String(loc.continent_code ?? '').trim().toUpperCase(),
      latitude,
      longitude,
      timezone: String(body.time_zone?.name ?? '').trim(),
      asnNumber: String(body.asn?.as_number ?? '').trim(),
      asnOrg: String(body.asn?.organization ?? '').trim(),
      fetchedAt: new Date().toISOString(),
    },
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function geoEnrichDatabase(
  db: DatabaseSync,
  options: GeoEnrichOptions = {}
): Promise<GeoEnrichSummary> {
  ensureGeoSchema(db);
  const limit = Math.max(0, Math.trunc(options.limit ?? DEFAULT_GEO_LIMIT));
  const budget = Math.max(1, Math.trunc(options.budget ?? DEFAULT_GEO_DAILY_BUDGET));
  const now = options.now ? options.now() : new Date();
  const budgetDay = now.toISOString().slice(0, 10);
  const fetcher = options.fetcher ?? fetch;
  const delayMs = Math.max(0, options.delayMs ?? 0);

  const aggregated = aggregateDatabase(db);
  const candidates = selectGeoAttackers(aggregated.correlation.ipDirectory as any[]);
  const cachedRows = db.prepare('SELECT ip FROM geo_cache').all() as any[];
  const cachedSet = new Set(cachedRows.map((r) => String(r.ip)));
  const pending = candidates.filter((p) => !cachedSet.has(p.ip));

  const usageRow = db.prepare('SELECT used FROM geo_usage WHERE day = ?').get(budgetDay) as any;
  let used = Number(usageRow?.used ?? 0);

  const summary: GeoEnrichSummary = {
    totalAttackers: candidates.length,
    alreadyCached: candidates.length - pending.length,
    pendingBefore: pending.length,
    requested: 0,
    cachedNow: 0,
    failed: 0,
    remainingPending: pending.length,
    apiError: null,
    budgetDay,
    budgetUsed: used,
    budget,
    budgetExhausted: used >= budget,
    cachedWithCoords: 0,
  };

  if (limit === 0 || pending.length === 0 || used >= budget) {
    summary.cachedWithCoords = Number(
      (db.prepare('SELECT COUNT(*) AS c FROM geo_cache WHERE latitude IS NOT NULL AND longitude IS NOT NULL').get() as any).c
    );
    return summary;
  }

  const apiKey = (options.apiKey ?? loadGeoApiKey(options.envFile) ?? '').trim();
  if (!apiKey) {
    throw new Error(
      'Falta IPGEOLOCATION_KEY. Definila en .env (IPGEOLOCATION_KEY=...) o como variable de entorno.'
    );
  }

  const available = Math.max(0, budget - used);
  const toRequest = Math.min(limit, pending.length, available);
  const insCache = db.prepare(
    `INSERT OR REPLACE INTO geo_cache
      (ip, city, region, country_code, country_name, continent_code, latitude, longitude, timezone, asn_number, asn_org, fetched_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const upsertUsage = db.prepare(
    `INSERT INTO geo_usage (day, used) VALUES (?, ?)
     ON CONFLICT(day) DO UPDATE SET used = used + excluded.used`
  );

  for (let i = 0; i < toRequest; i++) {
    const ip = pending[i].ip;
    const result = await requestGeoLocation(ip, apiKey, fetcher);
    summary.requested++;

    if (result.status === 200 && result.location) {
      const g = result.location;
      insCache.run(
        ip,
        g.city,
        g.region,
        g.countryCode,
        g.countryName,
        g.continentCode,
        g.latitude,
        g.longitude,
        g.timezone,
        g.asnNumber,
        g.asnOrg,
        g.fetchedAt
      );
      const credits = Math.max(1, Math.trunc(result.credits ?? 1));
      used += credits;
      upsertUsage.run(budgetDay, credits);
      summary.cachedNow++;
      options.onProgress?.({ index: i + 1, total: toRequest, ip, status: 'ok' });
    } else {
      summary.failed++;
      const message = redact(result.message ?? `Error HTTP ${result.status}`, apiKey);
      options.onProgress?.({ index: i + 1, total: toRequest, ip, status: 'error', message });
      summary.apiError = message;
      // 401/403/429, error de red o 5xx: detener para preservar cuota y lo ya guardado.
      if (result.status === 0 || result.status === 401 || result.status === 403 || result.status === 429 || result.status >= 500) {
        break;
      }
    }

    if (delayMs > 0 && i < toRequest - 1) await sleep(delayMs);
  }

  summary.budgetUsed = used;
  summary.budgetExhausted = used >= budget;
  const stillCached = db.prepare('SELECT ip FROM geo_cache').all() as any[];
  const cachedAfter = new Set(stillCached.map((r) => String(r.ip)));
  summary.remainingPending = pending.filter((p) => !cachedAfter.has(p.ip)).length;
  summary.cachedWithCoords = Number(
    (db.prepare('SELECT COUNT(*) AS c FROM geo_cache WHERE latitude IS NOT NULL AND longitude IS NOT NULL').get() as any).c
  );
  return summary;
}
