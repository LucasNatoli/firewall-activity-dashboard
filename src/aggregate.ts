import { DatabaseSync } from 'node:sqlite';
import net from 'node:net';
import { classifyUfwPort, isCloudflareIp, isPublicIp } from './classify.ts';
import type { IpStats, StatusSnapshot } from './types.ts';
import {
  formatLocalIso,
  inc,
  localDayKey,
  localHour,
  round1,
} from './util.ts';

function topEntries<K, V>(map: Map<K, V>, limit: number): Array<[K, V]> {
  return [...map.entries()].slice(0, limit);
}

function sortedCountEntries(map: Map<string, number>, limit: number): Array<{ key: string; count: number }> {
  return [...map.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, limit)
    .map(([key, count]) => ({ key, count }));
}

function countToObjects(map: Map<string, number>, keyName: string, limit = 20): Array<Record<string, any>> {
  return sortedCountEntries(map, limit).map(({ key, count }) => ({ [keyName]: key, count }));
}

function safeJsonParse<T>(text: string): T | null {
  try {
    return JSON.parse(text) as T;
  } catch {
    return null;
  }
}

function newStats(ip: string): IpStats {
  return {
    ip,
    nginxRequests: 0,
    nginxAttacks: 0,
    nginxErrors: 0,
    ufwBlocks: 0,
    fail2banEvents: 0,
    fail2banBans: 0,
    fail2banUnbans: 0,
    tags: new Set<string>(),
    jails: new Set<string>(),
    firstMs: Number.POSITIVE_INFINITY,
    lastMs: Number.NEGATIVE_INFINITY,
  };
}

export interface AggregateResult {
  meta: Record<string, any>;
  kpis: Record<string, any>;
  daily: Record<string, any>;
  heatmaps: Record<string, any>;
  nginx: Record<string, any>;
  ufw: Record<string, any>;
  fail2ban: Record<string, any>;
  correlation: Record<string, any>;
  geo: Record<string, any>;
}

export function aggregateDatabase(db: DatabaseSync): AggregateResult {
  // --- rango temporal ---
  let minMs: number | null = null;
  let maxMs: number | null = null;
  for (const table of ['nginx_access', 'nginx_errors', 'ufw_events', 'fail2ban_events']) {
    const row = db.prepare(`SELECT MIN(ts_ms) AS mn, MAX(ts_ms) AS mx FROM ${table}`).get() as any;
    if (row && row.mn !== null && row.mn !== undefined) {
      const mn = Number(row.mn);
      const mx = Number(row.mx);
      if (minMs === null || mn < minMs) minMs = mn;
      if (maxMs === null || mx > maxMs) maxMs = mx;
    }
  }

  const days: string[] = [];
  if (minMs !== null && maxMs !== null) {
    const d = new Date(minMs);
    d.setHours(0, 0, 0, 0);
    const end = new Date(maxMs);
    end.setHours(0, 0, 0, 0);
    while (d.getTime() <= end.getTime()) {
      days.push(localDayKey(d.getTime()));
      d.setDate(d.getDate() + 1);
    }
  }
  const dayIndex = new Map<string, number>();
  days.forEach((day, i) => dayIndex.set(day, i));

  const zeros = (n: number) => Array.from({ length: n }, () => 0);
  const zerosMatrix = () => days.map(() => Array.from({ length: 24 }, () => 0));

  const daily = {
    days,
    nginx: {
      requests: zeros(days.length),
      attacks: zeros(days.length),
      errors: zeros(days.length),
      status4xx: zeros(days.length),
      status5xx: zeros(days.length),
      status444: zeros(days.length),
    },
    ufw: { blocks: zeros(days.length) },
    fail2ban: {
      bans: zeros(days.length),
      unbans: zeros(days.length),
      found: zeros(days.length),
      restoreBans: zeros(days.length),
    },
  };

  const heat = {
    nginxRequests: zerosMatrix(),
    ufwBlocks: zerosMatrix(),
    fail2banBans: zerosMatrix(),
  };

  const ipStats = new Map<string, IpStats>();
  const getIpStats = (ip: string | null | undefined): IpStats | null => {
    if (!ip || net.isIP(ip) === 0) return null;
    let s = ipStats.get(ip);
    if (!s) {
      s = newStats(ip);
      ipStats.set(ip, s);
    }
    return s;
  };
  const touchIp = (ip: string | null | undefined, ms: number): IpStats | null => {
    const s = getIpStats(ip);
    if (!s) return null;
    if (ms < s.firstMs) s.firstMs = ms;
    if (ms > s.lastMs) s.lastMs = ms;
    return s;
  };

  // --- nginx access ---
  const statusMap = new Map<string, number>();
  const methodMap = new Map<string, number>();
  const pathMap = new Map<string, number>();
  const attackPathMap = new Map<string, number>();
  const categoryMap = new Map<string, number>();
  const agentMap = new Map<string, number>();
  const logfileMap = new Map<string, number>();
  const nginxIps = new Map<
    string,
    { count: number; attacks: number; tags: Set<string>; lastMs: number }
  >();
  let nginxTotal = 0;
  let nginxAttacks = 0;
  let nginx4xx = 0;
  let nginx5xx = 0;
  let nginx444 = 0;

  const naRows = db
    .prepare(
      `SELECT ts_ms, logfile, remote_addr, method, path, status, user_agent, categories, is_attack
       FROM nginx_access ORDER BY ts_ms`
    )
    .all() as any[];

  for (const row of naRows) {
    const ms = Number(row.ts_ms);
    const status = Number(row.status);
    const attack = Number(row.is_attack) === 1;
    const ip = String(row.remote_addr);
    const dk = localDayKey(ms);
    const di = dayIndex.get(dk);
    const hr = localHour(ms);

    nginxTotal++;
    if (attack) nginxAttacks++;
    if (status >= 400 && status < 500) nginx4xx++;
    if (status >= 500) nginx5xx++;
    if (status === 444) nginx444++;

    if (di !== undefined) {
      daily.nginx.requests[di]++;
      if (attack) daily.nginx.attacks[di]++;
      if (status >= 400 && status < 500) daily.nginx.status4xx[di]++;
      if (status >= 500) daily.nginx.status5xx[di]++;
      if (status === 444) daily.nginx.status444[di]++;
      heat.nginxRequests[di][hr]++;
    }

    inc(statusMap, String(status));
    inc(methodMap, String(row.method || 'UNKNOWN'));
    inc(pathMap, String(row.path || '/'));
    if (attack) inc(attackPathMap, String(row.path || '/'));
    inc(agentMap, String(row.user_agent || '-'));
    inc(logfileMap, String(row.logfile || '-'));

    const cats = String(row.categories ?? '')
      .split(',')
      .map((c) => c.trim())
      .filter(Boolean);
    for (const c of cats) inc(categoryMap, c);

    let nip = nginxIps.get(ip);
    if (!nip) {
      nip = { count: 0, attacks: 0, tags: new Set<string>(), lastMs: 0 };
      nginxIps.set(ip, nip);
    }
    nip.count++;
    if (attack) nip.attacks++;
    if (ms > nip.lastMs) nip.lastMs = ms;
    for (const c of cats) nip.tags.add(c);

    const stats = touchIp(ip, ms);
    if (stats) {
      stats.nginxRequests++;
      if (attack) stats.nginxAttacks++;
      for (const c of cats) stats.tags.add(c);
    }
  }

  // --- nginx errors ---
  const errorLevelMap = new Map<string, number>();
  const errorTypeMap = new Map<string, number>();
  const errorServerMap = new Map<string, number>();
  let nginxErrorsTotal = 0;

  const neRows = db
    .prepare('SELECT ts_ms, level, error_type, client_ip, server_name FROM nginx_errors')
    .all() as any[];
  for (const row of neRows) {
    const ms = Number(row.ts_ms);
    nginxErrorsTotal++;
    inc(errorLevelMap, String(row.level || 'error'));
    inc(errorTypeMap, String(row.error_type || 'other'));
    inc(errorServerMap, String(row.server_name || '-'));
    const di = dayIndex.get(localDayKey(ms));
    if (di !== undefined) daily.nginx.errors[di]++;
    const stats = touchIp(row.client_ip, ms);
    if (stats) stats.nginxErrors++;
  }

  const recentAttacks = (
    db
      .prepare(
        `SELECT ts_ms, remote_addr, method, path, status, user_agent, categories
         FROM nginx_access WHERE is_attack = 1 ORDER BY ts_ms DESC LIMIT 80`
      )
      .all() as any[]
  ).map((r) => ({
    ts: formatLocalIso(Number(r.ts_ms)),
    ip: String(r.remote_addr),
    method: String(r.method),
    path: String(r.path),
    status: Number(r.status),
    userAgent: String(r.user_agent || '-'),
    categories: String(r.categories ?? '')
      .split(',')
      .map((c) => c.trim())
      .filter(Boolean),
  }));

  const recentErrors = (
    db
      .prepare(
        `SELECT ts_ms, level, error_type, client_ip, server_name, request, message
         FROM nginx_errors ORDER BY ts_ms DESC LIMIT 60`
      )
      .all() as any[]
  ).map((r) => ({
    ts: formatLocalIso(Number(r.ts_ms)),
    level: String(r.level),
    type: String(r.error_type || 'other'),
    clientIp: r.client_ip ? String(r.client_ip) : null,
    serverName: r.server_name ? String(r.server_name) : null,
    request: r.request ? String(r.request) : null,
    message: String(r.message),
  }));

  const nginxTopIps = [...nginxIps.entries()]
    .sort((a, b) => b[1].count - a[1].count || b[1].attacks - a[1].attacks || a[0].localeCompare(b[0]))
    .slice(0, 20)
    .map(([ip, v]) => ({
      ip,
      count: v.count,
      attacks: v.attacks,
      categories: [...v.tags].sort(),
      isCloudflareEdge: isCloudflareIp(ip),
      lastSeen: formatLocalIso(v.lastMs),
    }));

  const nginx = {
    statuses: sortedCountEntries(statusMap, 30)
      .map(({ key, count }) => ({ status: Number(key), count }))
      .sort((a, b) => a.status - b.status),
    methods: countToObjects(methodMap, 'method', 12),
    topPaths: countToObjects(pathMap, 'path', 20),
    attackPaths: countToObjects(attackPathMap, 'path', 20),
    categories: countToObjects(categoryMap, 'category', 20),
    topIps: nginxTopIps,
    topAgents: [...agentMap.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 12)
      .map(([userAgent, count]) => ({ userAgent, count })),
    logfiles: countToObjects(logfileMap, 'logfile', 25),
    recentAttacks,
    errors: {
      total: nginxErrorsTotal,
      byLevel: countToObjects(errorLevelMap, 'level', 10),
      byType: countToObjects(errorTypeMap, 'type', 15),
      topServers: countToObjects(errorServerMap, 'server', 15),
      recent: recentErrors,
    },
  };

  // --- UFW ---
  const ufwActionMap = new Map<string, number>();
  const ufwProtoMap = new Map<string, number>();
  const ufwPortMap = new Map<string, number>();
  const ufwCategoryMap = new Map<string, number>();
  const ufwLogfileMap = new Map<string, number>();
  const ufwSources = new Map<
    string,
    { count: number; firstMs: number; lastMs: number; ports: Map<string, number> }
  >();
  let ufwTotal = 0;

  const ufwRows = db
    .prepare('SELECT ts_ms, logfile, action, src, proto, dpt FROM ufw_events ORDER BY ts_ms')
    .all() as any[];
  for (const row of ufwRows) {
    const ms = Number(row.ts_ms);
    const src = String(row.src);
    const proto = String(row.proto || 'UNKNOWN');
    const dpt = row.dpt === null || row.dpt === undefined ? null : Number(row.dpt);
    const portInfo = classifyUfwPort(dpt, proto);
    ufwTotal++;

    inc(ufwActionMap, String(row.action || 'UNKNOWN'));
    inc(ufwProtoMap, proto);
    inc(ufwCategoryMap, portInfo.category);
    inc(ufwLogfileMap, String(row.logfile || '-'));
    if (dpt) inc(ufwPortMap, String(dpt));

    const di = dayIndex.get(localDayKey(ms));
    if (di !== undefined) {
      daily.ufw.blocks[di]++;
      heat.ufwBlocks[di][localHour(ms)]++;
    }

    let s = ufwSources.get(src);
    if (!s) {
      s = { count: 0, firstMs: ms, lastMs: ms, ports: new Map<string, number>() };
      ufwSources.set(src, s);
    }
    s.count++;
    if (ms < s.firstMs) s.firstMs = ms;
    if (ms > s.lastMs) s.lastMs = ms;
    if (dpt) inc(s.ports, String(dpt));

    const stats = touchIp(src, ms);
    if (stats) stats.ufwBlocks++;
  }

  const ufwTopPorts = [...ufwPortMap.entries()]
    .sort((a, b) => b[1] - a[1] || Number(a[0]) - Number(b[0]))
    .slice(0, 20)
    .map(([port, count]) => {
      const info = classifyUfwPort(Number(port), 'TCP');
      return { port: Number(port), service: info.service, category: info.category, count };
    });

  const ufwTopIps = [...ufwSources.entries()]
    .sort((a, b) => b[1].count - a[1].count || a[0].localeCompare(b[0]))
    .slice(0, 20)
    .map(([ip, v]) => {
      const ports = [...v.ports.entries()]
        .sort((a, b) => b[1] - a[1])
        .slice(0, 5)
        .map(([port]) => Number(port));
      const categories = [...new Set(ports.map((p) => classifyUfwPort(p, 'TCP').category))].sort();
      return {
        ip,
        count: v.count,
        firstSeen: formatLocalIso(v.firstMs),
        lastSeen: formatLocalIso(v.lastMs),
        ports,
        categories,
        isCloudflareEdge: isCloudflareIp(ip),
      };
    });

  const recentBlocks = (
    db
      .prepare(
        `SELECT ts_ms, action, src, dst, proto, spt, dpt
         FROM ufw_events ORDER BY ts_ms DESC LIMIT 60`
      )
      .all() as any[]
  ).map((r) => {
    const dpt = r.dpt === null || r.dpt === undefined ? null : Number(r.dpt);
    const info = classifyUfwPort(dpt, String(r.proto || ''));
    return {
      ts: formatLocalIso(Number(r.ts_ms)),
      action: String(r.action),
      src: String(r.src),
      dst: String(r.dst),
      proto: String(r.proto),
      spt: r.spt === null || r.spt === undefined ? null : Number(r.spt),
      dpt,
      service: info.service,
      category: info.category,
    };
  });

  const ufw = {
    total: ufwTotal,
    actions: countToObjects(ufwActionMap, 'action', 10),
    protocols: countToObjects(ufwProtoMap, 'proto', 12),
    categories: countToObjects(ufwCategoryMap, 'category', 15),
    topPorts: ufwTopPorts,
    topIps: ufwTopIps,
    logfiles: countToObjects(ufwLogfileMap, 'logfile', 10),
    recent: recentBlocks,
  };

  // --- fail2ban ---
  const f2bEventMap = new Map<string, number>();
  const f2bJailStats = new Map<
    string,
    {
      jail: string;
      events: number;
      bans: number;
      unbans: number;
      found: number;
      ignores: number;
      restoreBans: number;
      alreadyBanned: number;
      other: number;
    }
  >();
  const f2bIps = new Map<
    string,
    {
      ip: string;
      events: number;
      bans: number;
      unbans: number;
      restoreBans: number;
      found: number;
      ignores: number;
      jails: Set<string>;
      lastMs: number;
    }
  >();
  let f2bJailEvents = 0;

  const f2bRows = db
    .prepare('SELECT ts_ms, jail, event, ip FROM fail2ban_events WHERE jail IS NOT NULL ORDER BY ts_ms')
    .all() as any[];
  for (const row of f2bRows) {
    const ms = Number(row.ts_ms);
    const jail = String(row.jail);
    const event = String(row.event || 'Other');
    const ip = row.ip ? String(row.ip) : null;
    f2bJailEvents++;
    inc(f2bEventMap, event);

    let js = f2bJailStats.get(jail);
    if (!js) {
      js = {
        jail,
        events: 0,
        bans: 0,
        unbans: 0,
        found: 0,
        ignores: 0,
        restoreBans: 0,
        alreadyBanned: 0,
        other: 0,
      };
      f2bJailStats.set(jail, js);
    }
    js.events++;
    if (event === 'Ban') js.bans++;
    else if (event === 'Unban') js.unbans++;
    else if (event === 'Found') js.found++;
    else if (event === 'Ignore') js.ignores++;
    else if (event === 'RestoreBan') js.restoreBans++;
    else if (event === 'AlreadyBanned') js.alreadyBanned++;
    else js.other++;

    const di = dayIndex.get(localDayKey(ms));
    if (di !== undefined) {
      if (event === 'Ban') {
        daily.fail2ban.bans[di]++;
        heat.fail2banBans[di][localHour(ms)]++;
      } else if (event === 'Unban') daily.fail2ban.unbans[di]++;
      else if (event === 'Found') daily.fail2ban.found[di]++;
      else if (event === 'RestoreBan') daily.fail2ban.restoreBans[di]++;
    }

    if (ip && net.isIP(ip) !== 0) {
      let fip = f2bIps.get(ip);
      if (!fip) {
        fip = {
          ip,
          events: 0,
          bans: 0,
          unbans: 0,
          restoreBans: 0,
          found: 0,
          ignores: 0,
          jails: new Set<string>(),
          lastMs: ms,
        };
        f2bIps.set(ip, fip);
      }
      if (ms > fip.lastMs) fip.lastMs = ms;
      if (event === 'Ignore') {
        fip.ignores++;
      } else {
        fip.events++;
        fip.jails.add(jail);
        if (event === 'Ban') fip.bans++;
        else if (event === 'Unban') fip.unbans++;
        else if (event === 'RestoreBan') fip.restoreBans++;
        else if (event === 'Found') fip.found++;
        const stats = touchIp(ip, ms);
        if (stats) {
          stats.fail2banEvents++;
          stats.jails.add(jail);
          stats.tags.add(`jail:${jail}`);
          if (event === 'Ban') stats.fail2banBans++;
          if (event === 'Unban') stats.fail2banUnbans++;
        }
      }
    }
  }

  const statusRow = db.prepare('SELECT collected_at, payload FROM status_snapshot WHERE id = 1').get() as any;
  let statusSnapshot: StatusSnapshot | null = null;
  if (statusRow) statusSnapshot = safeJsonParse<StatusSnapshot>(String(statusRow.payload));
  const statusF2b = statusSnapshot?.fail2ban;
  const statusAvailable = Boolean(statusF2b?.available);
  const statusJails = statusF2b?.jails ?? {};

  const jailNames = new Set<string>([...f2bJailStats.keys(), ...Object.keys(statusJails)]);
  const jails = [...jailNames]
    .map((jail) => {
      const s = f2bJailStats.get(jail);
      const live = statusJails[jail];
      return {
        jail,
        events: s?.events ?? 0,
        bans: s?.bans ?? 0,
        unbans: s?.unbans ?? 0,
        found: s?.found ?? 0,
        ignores: s?.ignores ?? 0,
        restoreBans: s?.restoreBans ?? 0,
        alreadyBanned: s?.alreadyBanned ?? 0,
        other: s?.other ?? 0,
        statusAvailable,
        currentlyBanned: live ? live.currentlyBanned : null,
        totalBanned: live ? live.totalBanned : null,
        bannedIps: live ? live.bannedIps : [],
      };
    })
    .sort(
      (a, b) =>
        (b.currentlyBanned ?? -1) - (a.currentlyBanned ?? -1) ||
        b.bans - a.bans ||
        a.jail.localeCompare(b.jail)
    );

  const activeBansTotal = statusAvailable
    ? jails.reduce((sum, j) => sum + (j.currentlyBanned ?? 0), 0)
    : null;

  const f2bTopIps = [...f2bIps.values()]
    .sort((a, b) => b.bans - a.bans || b.events - a.events || b.restoreBans - a.restoreBans || a.ip.localeCompare(b.ip))
    .slice(0, 20)
    .map((v) => ({
      ip: v.ip,
      events: v.events,
      bans: v.bans,
      unbans: v.unbans,
      restoreBans: v.restoreBans,
      found: v.found,
      ignores: v.ignores,
      jails: [...v.jails].sort(),
      lastSeen: formatLocalIso(v.lastMs),
    }));

  const recentF2b = (
    db
      .prepare(
        `SELECT ts_ms, jail, event, ip
         FROM fail2ban_events
         WHERE jail IS NOT NULL AND event NOT IN ('Ignore', 'Other')
         ORDER BY ts_ms DESC LIMIT 80`
      )
      .all() as any[]
  ).map((r) => ({
    ts: formatLocalIso(Number(r.ts_ms)),
    jail: String(r.jail),
    event: String(r.event),
    ip: r.ip ? String(r.ip) : null,
  }));

  const fail2ban = {
    statusAvailable,
    statusCollectedAt: statusRow ? String(statusRow.collected_at) : null,
    statusError: statusF2b?.error ?? null,
    totalJailEvents: f2bJailEvents,
    events: countToObjects(f2bEventMap, 'event', 15),
    jails,
    topIps: f2bTopIps,
    recent: recentF2b,
  };

  // --- correlacion por IP ---
  const finalized = [...ipStats.values()].map((s) => {
    const cf = isCloudflareIp(s.ip);
    const tags = new Set(s.tags);
    if (cf) tags.add('cloudflare-edge');
    const firstMs = Number.isFinite(s.firstMs) ? s.firstMs : 0;
    const lastMs = Number.isFinite(s.lastMs) ? s.lastMs : 0;
    const score =
      s.fail2banBans * 10000 +
      s.nginxAttacks * 100 +
      s.fail2banEvents * 10 +
      s.nginxErrors * 5 +
      s.ufwBlocks * 0.05 +
      s.nginxRequests * 0.02;
    return {
      ip: s.ip,
      nginxRequests: s.nginxRequests,
      nginxAttacks: s.nginxAttacks,
      nginxErrors: s.nginxErrors,
      ufwBlocks: s.ufwBlocks,
      fail2banEvents: s.fail2banEvents,
      fail2banBans: s.fail2banBans,
      fail2banUnbans: s.fail2banUnbans,
      tags: [...tags].sort(),
      isCloudflareEdge: cf,
      firstSeen: formatLocalIso(firstMs),
      lastSeen: formatLocalIso(lastMs),
      _score: score,
    };
  });
  finalized.sort(
    (a, b) =>
      b._score - a._score ||
      b.nginxAttacks - a.nginxAttacks ||
      b.ufwBlocks - a.ufwBlocks ||
      a.ip.localeCompare(b.ip)
  );
  const cleanIp = (v: any) => {
    const { _score, ...rest } = v;
    return rest;
  };
  const geoCache = new Map<string, any>();
  try {
    const geoRows = db
      .prepare(
        `SELECT ip, city, region, country_code, country_name, continent_code, latitude, longitude,
                timezone, asn_number, asn_org, fetched_at
         FROM geo_cache`
      )
      .all() as any[];
    for (const row of geoRows) {
      geoCache.set(String(row.ip), {
        city: String(row.city ?? ''),
        region: String(row.region ?? ''),
        countryCode: String(row.country_code ?? ''),
        countryName: String(row.country_name ?? ''),
        continentCode: String(row.continent_code ?? ''),
        latitude: row.latitude === null || row.latitude === undefined ? null : Number(row.latitude),
        longitude: row.longitude === null || row.longitude === undefined ? null : Number(row.longitude),
        timezone: String(row.timezone ?? ''),
        asnNumber: String(row.asn_number ?? ''),
        asnOrg: String(row.asn_org ?? ''),
        fetchedAt: String(row.fetched_at ?? ''),
      });
    }
  } catch {
    // base antigua sin tablas geo
  }
  let geoUsage: { day: string; used: number } | null = null;
  try {
    const usageRow = db.prepare('SELECT day, used FROM geo_usage ORDER BY day DESC LIMIT 1').get() as any;
    if (usageRow) geoUsage = { day: String(usageRow.day), used: Number(usageRow.used) };
  } catch {
    // base antigua sin tablas geo
  }

  const ipDirectory = finalized.slice(0, 30000).map((v) => {
    const clean = cleanIp(v);
    const g = geoCache.get(clean.ip);
    if (g) clean.geo = g;
    return clean;
  });
  const correlationTopIps = ipDirectory.slice(0, 100);

  let geoAttackersTotal = 0;
  let geoAttackersLocated = 0;
  const cityMap = new Map<string, any>();
  for (const p of ipDirectory) {
    const confirmed = p.nginxAttacks > 0 || p.fail2banBans > 0;
    if (!confirmed) continue;
    if (p.isCloudflareEdge || (p.tags || []).includes('bot') || !isPublicIp(p.ip)) continue;
    geoAttackersTotal++;
    const g = p.geo;
    if (!g || typeof g.latitude !== 'number' || typeof g.longitude !== 'number') continue;
    geoAttackersLocated++;
    const city = g.city || g.region || g.countryName || 'Desconocida';
    const key = `${g.countryCode}|${g.region}|${g.city}`;
    let c = cityMap.get(key);
    if (!c) {
      c = {
        city,
        region: g.region,
        country: g.countryName,
        countryCode: g.countryCode,
        continentCode: g.continentCode,
        latitude: 0,
        longitude: 0,
        ips: 0,
        nginxAttacks: 0,
        fail2banBans: 0,
        fail2banEvents: 0,
        ufwBlocks: 0,
        _latSum: 0,
        _lonSum: 0,
        _top: [] as any[],
      };
      cityMap.set(key, c);
    }
    c.ips++;
    c.nginxAttacks += p.nginxAttacks;
    c.fail2banBans += p.fail2banBans;
    c.fail2banEvents += p.fail2banEvents;
    c.ufwBlocks += p.ufwBlocks;
    c._latSum += g.latitude;
    c._lonSum += g.longitude;
    c._top.push({
      ip: p.ip,
      nginxAttacks: p.nginxAttacks,
      fail2banBans: p.fail2banBans,
      fail2banEvents: p.fail2banEvents,
      ufwBlocks: p.ufwBlocks,
      tags: p.tags,
    });
  }
  const geoCities = [...cityMap.values()]
    .map((c) => {
      const topIps = c._top
        .slice()
        .sort(
          (a: any, b: any) =>
            b.fail2banBans * 10000 +
            b.nginxAttacks * 100 +
            b.fail2banEvents * 10 -
            (a.fail2banBans * 10000 + a.nginxAttacks * 100 + a.fail2banEvents * 10) ||
            a.ip.localeCompare(b.ip)
        )
        .slice(0, 8);
      const score =
        c.fail2banBans * 10000 +
        c.nginxAttacks * 100 +
        c.fail2banEvents * 10 +
        c.ips * 25 +
        c.ufwBlocks * 0.05;
      return {
        city: c.city,
        region: c.region,
        country: c.country,
        countryCode: c.countryCode,
        continentCode: c.continentCode,
        latitude: Math.round((c._latSum / c.ips) * 100000) / 100000,
        longitude: Math.round((c._lonSum / c.ips) * 100000) / 100000,
        ips: c.ips,
        nginxAttacks: c.nginxAttacks,
        fail2banBans: c.fail2banBans,
        fail2banEvents: c.fail2banEvents,
        ufwBlocks: c.ufwBlocks,
        topIps,
        _score: score,
      };
    })
    .sort((a, b) => b._score - a._score || a.city.localeCompare(b.city))
    .map(({ _score, ...rest }) => rest);

  const geo = {
    coverage: {
      totalAttackers: geoAttackersTotal,
      geolocated: geoAttackersLocated,
      pending: Math.max(0, geoAttackersTotal - geoAttackersLocated),
      cachedEntries: geoCache.size,
    },
    usage: geoUsage,
    cities: geoCities,
  };

  const distinctFiles = (table: string): number => {
    const r = db.prepare(`SELECT COUNT(DISTINCT logfile) AS c FROM ${table}`).get() as any;
    return Number(r?.c ?? 0);
  };

  const statusNote =
    'Los logs de vhosts con real-IP muestran al cliente real; en el log por defecto las IPs dentro de rangos de Cloudflare pueden ser nodos edge.';

  const meta = {
    generatedAt: new Date().toISOString(),
    days: days.length,
    firstEvent: minMs !== null ? formatLocalIso(minMs) : null,
    lastEvent: maxMs !== null ? formatLocalIso(maxMs) : null,
    sources: {
      nginx: {
        access: nginxTotal,
        errors: nginxErrorsTotal,
        files: distinctFiles('nginx_access') + distinctFiles('nginx_errors'),
      },
      ufw: {
        events: ufwTotal,
        files: distinctFiles('ufw_events'),
      },
      fail2ban: {
        lines: Number((db.prepare('SELECT COUNT(*) AS c FROM fail2ban_events').get() as any).c),
        jailEvents: f2bJailEvents,
        files: distinctFiles('fail2ban_events'),
      },
    },
    status: {
      available: statusAvailable,
      ufwAvailable: Boolean(statusSnapshot?.ufw?.available),
      ufwStatus: statusSnapshot?.ufw?.status ?? null,
      collectedAt: statusRow ? String(statusRow.collected_at) : null,
    },
    note: statusNote,
  };

  const kpis = {
    totalEvents: nginxTotal + nginxErrorsTotal + ufwTotal + f2bJailEvents,
    nginxRequests: nginxTotal,
    nginxUniqueIps: nginxIps.size,
    nginxAttackRequests: nginxAttacks,
    nginxAttackRate: nginxTotal ? round1((nginxAttacks / nginxTotal) * 100) : 0,
    nginxErrors: nginxErrorsTotal,
    nginx4xx,
    nginx5xx,
    nginx444,
    ufwBlocks: ufwTotal,
    ufwUniqueIps: ufwSources.size,
    ufwTopPort: ufwTopPorts[0]?.port ?? null,
    fail2banBans: f2bEventMap.get('Ban') ?? 0,
    fail2banUnbans: f2bEventMap.get('Unban') ?? 0,
    fail2banRestoreBans: f2bEventMap.get('RestoreBan') ?? 0,
    fail2banFound: f2bEventMap.get('Found') ?? 0,
    fail2banActiveBans: activeBansTotal,
    fail2banJails: jails.length,
    totalUniqueIps: ipStats.size,
  };

  return {
    meta,
    kpis,
    daily,
    heatmaps: {
      days,
      nginxRequests: heat.nginxRequests,
      ufwBlocks: heat.ufwBlocks,
      fail2banBans: heat.fail2banBans,
    },
    nginx,
    ufw,
    fail2ban,
    correlation: {
      topIps: correlationTopIps,
      ipDirectory,
    },
    geo,
  };
}
