// API istemcisi. Tüm durum değiştiren isteklerde CSRF başlığı (X-Xenon-Request) gönderilir.

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

let onUnauthorized: (() => void) | null = null;
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn;
}

async function request<T>(method: string, url: string, body?: unknown): Promise<T> {
  const res = await fetch(url, {
    method,
    credentials: 'same-origin',
    headers: {
      'X-Xenon-Request': '1',
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  if (res.status === 401 && !url.startsWith('/api/auth/login')) {
    onUnauthorized?.();
  }
  if (!res.ok) {
    let msg = `${res.status} ${res.statusText}`;
    try {
      const p = await res.json();
      msg = p.detail || p.title || msg;
    } catch {
      /* gövde JSON değil */
    }
    throw new ApiError(res.status, msg);
  }
  const ct = res.headers.get('content-type') || '';
  if (ct.includes('application/json')) return (await res.json()) as T;
  return (await res.text()) as unknown as T;
}

export const api = {
  get: <T>(url: string) => request<T>('GET', url),
  post: <T>(url: string, body?: unknown) => request<T>('POST', url, body ?? {}),
  put: <T>(url: string, body: unknown) => request<T>('PUT', url, body),
  del: <T>(url: string) => request<T>('DELETE', url),
};

export function qs(params: Record<string, string | number | boolean | undefined | null>): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : '';
}

// ------------------------------------------------------------------ tipler

export interface TimeBucket { ts: number; count: number }
export interface TopItem { key: string; count: number; extra?: string | null }

export interface Dashboard {
  totalLogs: number;
  ipsAttacks: number;
  viruses: number;
  adminLoginFailed: number;
  vpnLoginFailed: number;
  localDenied: number;
  webBlocked: number;
  configChanged: number;
  timeline: TimeBucket[];
  attackTimeline: TimeBucket[];
  topAttackers: TopItem[];
  topCountries: TopItem[];
  topAttacks: TopItem[];
  topScannedPorts: TopItem[];
}

export interface LogRow {
  id: number;
  ts: string;
  device?: string;
  category: string;
  eventKind: string;
  importance?: string;
  srcName?: string;
  app?: string;
  devName?: string;
  type?: string;
  subtype?: string;
  level?: string;
  action?: string;
  srcIp?: string;
  srcPort?: number;
  srcCountry?: string;
  dstIp?: string;
  dstPort?: number;
  user?: string;
  service?: string;
  attack?: string;
  severity?: string;
  virus?: string;
  hostname?: string;
  catDesc?: string;
  msg?: string;
  logDesc?: string;
  remIp?: string;
  status?: string;
  reason?: string;
  sentByte?: number;
  rcvdByte?: number;
  fields?: Record<string, string>;
}

export interface LogPage { total: number; page: number; rows: LogRow[] }

export interface Status {
  version: string;
  uptimeSeconds: number;
  memoryMb: number;
  databaseBytes: number;
  dataDirectory: string;
  freeDiskBytes?: number;
  syslog: { udpPort?: number; tcpPorts?: number[]; activeTcp: number; allowAll: boolean; allowedSources: string[] };
  ingest: Record<string, number>;
  devices: { ip: string; count: number; lastSeen: string }[];
}

export interface Me { username: string; role: string }
