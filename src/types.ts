export interface NginxAccessRow {
  ts: string;
  ts_ms: number;
  logfile: string;
  remote_addr: string;
  method: string;
  path: string;
  query: string;
  protocol: string;
  status: number;
  bytes: number;
  referer: string;
  user_agent: string;
  categories: string;
  primary_category: string | null;
  is_attack: number;
}

export interface NginxErrorRow {
  ts: string;
  ts_ms: number;
  logfile: string;
  level: string;
  error_type: string;
  client_ip: string | null;
  server_name: string | null;
  request: string | null;
  upstream: string | null;
  message: string;
}

export interface UfwRow {
  ts: string;
  ts_ms: number;
  logfile: string;
  action: string;
  in_iface: string;
  out_iface: string;
  src: string;
  dst: string;
  proto: string;
  spt: number | null;
  dpt: number | null;
}

export interface Fail2banRow {
  ts: string;
  ts_ms: number;
  logfile: string;
  component: string;
  pid: number | null;
  level: string;
  jail: string | null;
  event: string;
  ip: string | null;
  message: string;
}

export interface StatusSnapshot {
  collectedAt: string;
  fail2ban?: {
    available: boolean;
    error?: string | null;
    jails?: Record<
      string,
      {
        currentlyBanned: number;
        totalBanned: number;
        bannedIps: string[];
      }
    >;
  };
  ufw?: {
    available: boolean;
    status?: string;
    raw?: string;
    error?: string | null;
  };
}

export interface IpStats {
  ip: string;
  nginxRequests: number;
  nginxAttacks: number;
  nginxErrors: number;
  ufwBlocks: number;
  fail2banEvents: number;
  fail2banBans: number;
  fail2banUnbans: number;
  tags: Set<string>;
  jails: Set<string>;
  firstMs: number;
  lastMs: number;
}
