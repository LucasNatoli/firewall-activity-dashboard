import fs from 'node:fs';
import path from 'node:path';

export interface CliArgs {
  _: string[];
  [key: string]: string | boolean | string[];
}

export function parseArgs(argv: string[]): CliArgs {
  const out: CliArgs = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq !== -1) {
        out[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith('--')) {
          out[arg.slice(2)] = next;
          i++;
        } else {
          out[arg.slice(2)] = true;
        }
      }
    } else {
      out._.push(arg);
    }
  }
  return out;
}

export function argString(args: CliArgs, key: string, fallback: string): string {
  const v = args[key];
  return typeof v === 'string' ? v : fallback;
}

export function argNumber(args: CliArgs, key: string, fallback: number): number {
  const v = args[key];
  if (typeof v !== 'string') return fallback;
  const n = Number(v);
  return Number.isFinite(n) ? n : fallback;
}

export function ensureDir(dir: string): void {
  fs.mkdirSync(dir, { recursive: true });
}

export function ensureParent(file: string): void {
  ensureDir(path.dirname(file));
}

export function readJsonFile<T>(file: string): T | null {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8')) as T;
  } catch {
    return null;
  }
}

export function writeJsonFile(file: string, value: unknown): void {
  ensureParent(file);
  fs.writeFileSync(file, JSON.stringify(value) + '\n', 'utf8');
}

export function pad2(n: number): string {
  return n < 10 ? `0${n}` : String(n);
}

/** Fecha local YYYY-MM-DD a partir de epoch en milisegundos. */
export function localDayKey(ms: number): string {
  const d = new Date(ms);
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
}

/** Hora local 0-23 a partir de epoch en milisegundos. */
export function localHour(ms: number): number {
  return new Date(ms).getHours();
}

/** ISO local sin offset, legible y estable para mostrar en el dashboard. */
export function formatLocalIso(ms: number): string {
  const d = new Date(ms);
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}T${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

export function inc(map: Map<string, number>, key: string, amount = 1): void {
  map.set(key, (map.get(key) ?? 0) + amount);
}

export function round1(n: number): number {
  return Math.round(n * 10) / 10;
}

export function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

export function toMapObject<T>(map: Map<string, T>): Record<string, T> {
  const out: Record<string, T> = {};
  for (const [k, v] of map) out[k] = v;
  return out;
}
