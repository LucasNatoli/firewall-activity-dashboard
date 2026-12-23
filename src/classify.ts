import net from 'node:net';
import { safeDecode } from './util.ts';

// Rangos oficiales de Cloudflare tomados de /etc/nginx/snippets/cloudflare-realip.conf.
const CLOUDFLARE_CIDRS = [
  '173.245.48.0/20',
  '103.21.244.0/22',
  '103.22.200.0/22',
  '103.31.4.0/22',
  '141.101.64.0/18',
  '108.162.192.0/18',
  '190.93.240.0/20',
  '188.114.96.0/20',
  '197.234.240.0/22',
  '198.41.128.0/17',
  '162.158.0.0/15',
  '104.16.0.0/13',
  '104.24.0.0/14',
  '172.64.0.0/13',
  '131.0.72.0/22',
  '2400:cb00::/32',
  '2606:4700::/32',
  '2803:f800::/32',
  '2405:b500::/32',
  '2405:8100::/32',
  '2a06:98c0::/29',
  '2c0f:f248::/32',
];

function ipv4ToBigInt(ip: string): bigint | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let n = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const v = Number(part);
    if (v > 255) return null;
    n = (n << 8n) + BigInt(v);
  }
  return n;
}

function ipv6ToBigInt(input: string): bigint | null {
  let ip = input.toLowerCase();
  const zone = ip.indexOf('%');
  if (zone >= 0) ip = ip.slice(0, zone);

  const lastColon = ip.lastIndexOf(':');
  if (lastColon >= 0 && ip.slice(lastColon + 1).includes('.')) {
    const v4 = ipv4ToBigInt(ip.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = ((v4 >> 16n) & 0xffffn).toString(16);
    const lo = (v4 & 0xffffn).toString(16);
    ip = `${ip.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = ip.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  let groups: string[];
  if (halves.length === 2) {
    const missing = 8 - left.length - right.length;
    if (missing < 0) return null;
    groups = [...left, ...Array.from({ length: missing }, () => '0'), ...right];
  } else {
    groups = left;
  }
  if (groups.length !== 8) return null;

  let n = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    n = (n << 16n) + BigInt(parseInt(g, 16));
  }
  return n;
}

function inCidr(ip: string, cidr: string, version: number): boolean {
  const [network, prefixRaw] = cidr.split('/');
  const prefix = Number(prefixRaw);
  const bits = version === 4 ? 32 : 128;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > bits) return false;
  const ipNum = version === 4 ? ipv4ToBigInt(ip) : ipv6ToBigInt(ip);
  const netNum = version === 4 ? ipv4ToBigInt(network) : ipv6ToBigInt(network);
  if (ipNum === null || netNum === null) return false;
  const shift = BigInt(bits - prefix);
  return ipNum >> shift === netNum >> shift;
}

export function isCloudflareIp(ip: string): boolean {
  const version = net.isIP(ip);
  if (version === 0) return false;
  const cidrs = CLOUDFLARE_CIDRS.filter((c) => (version === 4 ? !c.includes(':') : c.includes(':')));
  return cidrs.some((c) => inCidr(ip, c, version));
}

/** Excluye IPs privadas, loopback, link-local, CGNAT, multicast, reservadas y documentacion. */
export function isPublicIp(ip: string): boolean {
  const kind = net.isIP(ip);
  if (kind === 4) {
    const parts = ip.split('.').map((p) => Number(p));
    if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) return false;
    const [a, b, c] = parts;
    if (a === 0 || a === 10 || a === 127) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
    if (a === 192 && b === 168) return false;
    if (a === 198 && (b === 18 || b === 19)) return false;
    if (a === 198 && b === 51 && c === 100) return false;
    if (a === 203 && b === 0 && c === 113) return false;
    if (a >= 224) return false;
    return true;
  }
  if (kind === 6) {
    const lower = ip.toLowerCase();
    if (lower.startsWith('::ffff:')) {
      const v4 = lower.slice(7);
      return net.isIP(v4) === 4 ? isPublicIp(v4) : false;
    }
    if (lower === '::' || lower === '::1') return false;
    if (lower.startsWith('2001:db8') || lower.startsWith('2001:10') || lower.startsWith('2001:20')) return false;
    if (lower.startsWith('64:ff9b:')) return false;
    const first = parseInt(lower.split(':')[0] || '0', 16);
    if (!Number.isFinite(first)) return false;
    if ((first & 0xfe00) === 0xfc00) return false; // ULA fc00::/7
    if ((first & 0xffc0) === 0xfe80) return false; // link-local fe80::/10
    if ((first & 0xff00) === 0xff00) return false; // multicast ff00::/8
    return true;
  }
  return false;
}

export interface ParsedRequestLine {
  method: string;
  path: string;
  query: string;
  protocol: string;
}

export function parseRequestLine(request: string): ParsedRequestLine {
  const line = (request ?? '').trim();
  const match = /^(\S+)\s+(\S+)\s+(HTTP\/\S+)$/.exec(line);
  let method = 'UNKNOWN';
  let target = line;
  let protocol = '';
  if (match) {
    method = match[1];
    target = match[2];
    protocol = match[3];
  }

  let pathname = target;
  let query = '';
  if (/^https?:\/\//i.test(target)) {
    try {
      const u = new URL(target);
      pathname = u.pathname || '/';
      query = u.search ? u.search.slice(1) : '';
    } catch {
      // se conserva el target original
    }
  } else {
    const q = target.indexOf('?');
    if (q >= 0) {
      pathname = target.slice(0, q);
      query = target.slice(q + 1);
    }
  }
  if (!pathname) pathname = '/';
  return { method: method.toUpperCase(), path: pathname, query, protocol };
}

// Clasificacion de requests nginx.
const RE_DOTFILE = /(?:^|\/)\.(?!well-known(?:\/|$))[a-z0-9_.-]+/i;
const RE_SENSITIVE_FILE =
  /(?:^|\/)(?:wp-config|config|configuration|settings|env|credentials|secrets)\.(?:json|js|php|yml|yaml|ini|bak|old|txt|xml)$|\.(?:sql|bak|old|swp|sav|orig|dump)$|(?:^|\/)(?:backup|dump|database|db|site|www)[^/]*\.(?:sql|zip|tar|gz|rar|bak|old)$/i;
const RE_RCE = [
  /eval-stdin\.php/i,
  /vendor\/phpunit/i,
  /phpunit\/src\/util\/php/i,
  /pearcmd\.php/i,
  /php-cgi/i,
  /\/cgi-bin\//i,
  /\/(?:shell|cmd|webshell|backdoor)\.(?:php|jsp|asp|aspx)(?:$|\/)/i,
  /\/boaform\//i,
  /gponform/i,
  /setup\.cgi/i,
  /\/hnap1/i,
  /actuator\/gateway/i,
  /\$\{jndi/i,
  /\/thinkphp/i,
  /\/struts/i,
  /\/invoker\//i,
  /;wget\s/i,
  /;curl\s/i,
];
const RE_TRAVERSAL = /(?:^|[\/?])\.\.(?:\/|$)|%2e%2e|\.\.%2f|\.\.%5c|%252e/i;
const RE_SENSITIVE = new RegExp(
  '/(?:phpmyadmin|pma|adminer|phpinfo|server-status|server-info|actuator|debug|console|manager/html|host-manager|solr|jolokia|jmx-console|web-console|druid|nacos|_ignition|_profiler|telescope|containers/json|v2/_catalog)(?:/|$)',
  'i'
);
const RE_WORDPRESS = /wp-(?:admin|content|includes|login|json|cron|config)|xmlrpc\.php|wordpress/i;
const RE_ADMIN_SCAN =
  /(?:^|\/)(?:administracion|admin|admin\.php|administrator|wp-admin|cpanel|webmail|plesk|directadmin)(?:\/|$)/i;
const RE_SCANNER_UA =
  /sqlmap|nikto|nuclei|masscan|zgrab|gobuster|dirbuster|wpscan|whatweb|nmap|acunetix|nessus|openvas|censys|shodan|l9scan|leakix|wfuzz|ffuf|feroxbuster/i;
const RE_BOT_UA =
  /googlebot|bingbot|duckduckbot|yandexbot|baiduspider|semrush|ahrefs|facebookexternalhit|meta-webindexer|seranking|applebot|gptbot|claudebot|petalbot|mj12bot|dotbot/i;

const ATTACK_CATEGORIES = new Set([
  'rce',
  'traversal',
  'dotfile',
  'sensitive',
  'sensitive-file',
  'wordpress',
  'admin-scan',
  'scanner-ua',
  'suspicious-method',
]);

const CATEGORY_PRIORITY = [
  'rce',
  'traversal',
  'dotfile',
  'sensitive',
  'sensitive-file',
  'wordpress',
  'admin-scan',
  'scanner-ua',
  'suspicious-method',
  'bad-request',
  'bot',
];

const SAFE_METHODS = new Set(['GET', 'POST', 'HEAD', 'OPTIONS', 'PUT', 'DELETE', 'PATCH']);

export interface NginxClassification {
  categories: string[];
  primary: string | null;
  isAttack: boolean;
  isCloudflareEdge: boolean;
}

export function classifyNginxRequest(input: {
  method: string;
  path: string;
  query: string;
  status: number;
  userAgent: string;
  remoteAddr?: string;
}): NginxClassification {
  const categories: string[] = [];
  const add = (c: string) => {
    if (!categories.includes(c)) categories.push(c);
  };

  const lowerPath = (input.path || '/').toLowerCase();
  const decodedPath = safeDecode(lowerPath);
  const rawTarget = `${lowerPath}${input.query ? `?${input.query.toLowerCase()}` : ''}`;
  const decodedTarget = safeDecode(rawTarget);
  const ua = input.userAgent || '';

  if (RE_DOTFILE.test(decodedPath)) add('dotfile');
  if (RE_SENSITIVE_FILE.test(decodedPath)) add('sensitive-file');
  if (RE_RCE.some((re) => re.test(decodedTarget))) add('rce');
  if (RE_TRAVERSAL.test(rawTarget) || RE_TRAVERSAL.test(decodedTarget)) add('traversal');
  if (RE_TRAVERSAL.test(decodedPath)) add('traversal');
  if (RE_SENSITIVE.test(decodedTarget)) add('sensitive');
  if (RE_WORDPRESS.test(rawTarget)) add('wordpress');
  if (RE_ADMIN_SCAN.test(decodedPath)) add('admin-scan');
  if (RE_SCANNER_UA.test(ua)) add('scanner-ua');
  if (!SAFE_METHODS.has(input.method)) add('suspicious-method');
  if ([400, 405, 414].includes(input.status)) add('bad-request');
  if (RE_BOT_UA.test(ua) && !categories.includes('scanner-ua')) add('bot');

  const primary = CATEGORY_PRIORITY.find((c) => categories.includes(c)) ?? null;
  const isAttack = categories.some((c) => ATTACK_CATEGORIES.has(c)) || input.status === 444;
  const isCloudflareEdge = input.remoteAddr ? isCloudflareIp(input.remoteAddr) : false;

  return { categories, primary, isAttack, isCloudflareEdge };
}

export interface ErrorInfo {
  type: string;
  clientIp: string | null;
  serverName: string | null;
  request: string | null;
  upstream: string | null;
}

export function parseNginxError(message: string): ErrorInfo {
  const client = /client:\s*([^,\s]+)/.exec(message);
  const server = /server:\s*([^,\s]+)/.exec(message);
  const request = /request:\s*"([^"]*)"/.exec(message);
  const upstream = /upstream:\s*"([^"]*)"/.exec(message);

  let type = 'other';
  if (/connect\(\) failed/i.test(message)) type = 'upstream_connect_failed';
  else if (/upstream timed out|upstream prematurely closed|no live upstreams|upstream server temporarily disabled/i.test(message))
    type = 'upstream_error';
  else if (/open\(\) ".*" failed/i.test(message)) type = 'file_not_found';
  else if (/client intended to send too large body|request entity too large/i.test(message)) type = 'request_too_large';
  else if (/limiting requests|limiting connections/i.test(message)) type = 'rate_limit';
  else if (/access forbidden|directory index of/i.test(message)) type = 'forbidden';
  else if (/SSL_do_handshake|ssl_certificate|handshake/i.test(message)) type = 'tls_error';
  else if (/rewrite or internal redirection cycle/i.test(message)) type = 'rewrite_loop';
  else if (/no user|user was not found/i.test(message)) type = 'user_error';

  return {
    type,
    clientIp: client ? client[1] : null,
    serverName: server ? server[1] : null,
    request: request ? request[1] : null,
    upstream: upstream ? upstream[1] : null,
  };
}

export interface Fail2banEventInfo {
  jail: string | null;
  event: string;
  ip: string | null;
}

export function parseFail2banMessage(message: string): Fail2banEventInfo {
  const jailMatch = /^\[([^\]]+)\]\s*(.*)$/.exec(message);
  if (!jailMatch) {
    return { jail: null, event: 'Other', ip: null };
  }
  const jail = jailMatch[1];
  const rest = jailMatch[2];
  let event = 'Other';
  let ip: string | null = null;

  const patterns: Array<[RegExp, string]> = [
    [/^Restore Ban\s+(\S+)/, 'RestoreBan'],
    [/^Ban\s+(\S+)/, 'Ban'],
    [/^Unban\s+(\S+)/, 'Unban'],
    [/^Found\s+(\S+)/, 'Found'],
    [/^Ignore\s+(\S+)/, 'Ignore'],
    [/^(\S+)\s+already banned/, 'AlreadyBanned'],
  ];
  for (const [re, ev] of patterns) {
    const m = re.exec(rest);
    if (m) {
      event = ev;
      ip = m[1];
      break;
    }
  }
  if (ip) {
    ip = ip.replace(/^\[|\]$/g, '');
    if (net.isIP(ip) === 0) ip = null;
  }
  return { jail, event, ip };
}

const PORT_SERVICES: Record<number, string> = {
  21: 'ftp',
  22: 'ssh',
  23: 'telnet',
  25: 'smtp',
  53: 'dns',
  80: 'http',
  110: 'pop3',
  135: 'msrpc',
  139: 'netbios',
  143: 'imap',
  161: 'snmp',
  389: 'ldap',
  443: 'https',
  445: 'smb',
  465: 'smtps',
  587: 'submission',
  993: 'imaps',
  995: 'pop3s',
  1433: 'mssql',
  1521: 'oracle',
  1723: 'pptp',
  2049: 'nfs',
  2222: 'ssh-alt',
  2375: 'docker',
  3000: 'http-alt',
  3306: 'mysql',
  3389: 'rdp',
  34567: 'dvr',
  5060: 'sip',
  5432: 'postgres',
  5900: 'vnc',
  6379: 'redis',
  8000: 'http-alt',
  8080: 'http-proxy',
  8081: 'http-alt',
  8443: 'https-alt',
  8888: 'http-alt',
  9200: 'elasticsearch',
  11211: 'memcached',
  27017: 'mongodb',
};

const CATEGORY_PORTS: Record<string, Set<number>> = {
  'remote-access': new Set([22, 23, 2222, 3389, 5900, 5800, 1723]),
  database: new Set([1433, 1521, 3306, 5432, 6379, 9200, 27017, 11211, 5984, 9042]),
  'file-sharing': new Set([139, 445, 2049]),
  mail: new Set([25, 110, 143, 465, 587, 993, 995]),
  web: new Set([80, 443, 3000, 8000, 8080, 8081, 8443, 8888]),
  dns: new Set([53]),
  voip: new Set([5060, 5061]),
  iot: new Set([34567, 554, 1900, 5353, 37777]),
  management: new Set([135, 161, 389, 2375, 5985, 5986]),
};

export function classifyUfwPort(
  port: number | null | undefined,
  proto: string | null | undefined
): { service: string; category: string } {
  const p = port && port > 0 ? Number(port) : 0;
  const pr = (proto ?? '').toUpperCase();
  if (!p) {
    if (pr === 'ICMP' || pr === '1') return { service: 'icmp', category: 'other' };
    if (pr === 'ICMPV6' || pr === '58') return { service: 'icmpv6', category: 'other' };
    if (pr === '47') return { service: 'gre', category: 'other' };
    if (pr === '132') return { service: 'sctp', category: 'other' };
    return { service: 'unknown', category: 'other' };
  }
  const service = PORT_SERVICES[p] ?? (p > 1024 ? 'high-port' : 'unknown');
  let category = 'other';
  for (const [cat, ports] of Object.entries(CATEGORY_PORTS)) {
    if (ports.has(p)) {
      category = cat;
      break;
    }
  }
  return { service, category };
}
