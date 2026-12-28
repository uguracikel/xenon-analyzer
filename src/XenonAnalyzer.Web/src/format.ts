const nf = new Intl.NumberFormat('tr-TR');
export const num = (n: number | undefined | null) => (n == null ? '—' : nf.format(n));

const dtf = new Intl.DateTimeFormat('tr-TR', {
  year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
});
export const dt = (s: string | number) => dtf.format(new Date(s));

export function bytes(n: number | undefined | null): string {
  if (n == null) return '—';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v < 10 && i > 0 ? 1 : 0)} ${u[i]}`;
}

export function duration(sec: number): string {
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d) return `${d} gün ${h} sa`;
  if (h) return `${h} sa ${m} dk`;
  return `${m} dk`;
}

export function ago(s: string): string {
  const sec = Math.max(0, (Date.now() - new Date(s).getTime()) / 1000);
  if (sec < 60) return `${Math.floor(sec)} sn önce`;
  if (sec < 3600) return `${Math.floor(sec / 60)} dk önce`;
  if (sec < 86400) return `${Math.floor(sec / 3600)} sa önce`;
  return `${Math.floor(sec / 86400)} gün önce`;
}

export const KIND_LABELS: Record<string, string> = {
  None: '—',
  AdminLoginFailed: 'Admin girişi başarısız',
  AdminLoginSucceeded: 'Admin girişi',
  VpnLoginFailed: 'VPN girişi başarısız',
  VpnLoginSucceeded: 'VPN girişi',
  VpnTunnelUp: 'VPN tüneli açıldı',
  VpnTunnelDown: 'VPN tüneli kapandı',
  ConfigChanged: 'Yapılandırma değişti',
  IpsAttack: 'IPS saldırısı',
  VirusDetected: 'Virüs',
  WebBlocked: 'Web engellendi',
  LocalDenied: 'Engellenen bağlantı',
  IocMatch: 'Tehdit listesi eşleşmesi',
};

export const CATEGORY_LABELS: Record<string, string> = {
  TrafficForward: 'Trafik',
  TrafficLocal: 'Cihaza gelen trafik',
  TrafficOther: 'Trafik (diğer)',
  Ips: 'IPS',
  Virus: 'Antivirüs',
  WebFilter: 'Web filtre',
  AppControl: 'Uygulama kontrolü',
  DnsFilter: 'DNS filtre',
  Ssl: 'SSL',
  UtmOther: 'UTM (diğer)',
  EventSystem: 'Sistem olayı',
  EventVpn: 'VPN olayı',
  EventUser: 'Kullanıcı olayı',
  EventOther: 'Olay (diğer)',
  Unknown: 'Bilinmeyen',
};

export function bps(n: number | undefined | null): string {
  if (n == null) return '—';
  const u = ['bps', 'Kbps', 'Mbps', 'Gbps'];
  let i = 0;
  let v = n;
  while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; }
  return `${v.toFixed(v < 10 && i > 0 ? 1 : 0)} ${u[i]}`;
}

export const pct = (n: number | undefined | null) => (n == null ? '—' : `%${Math.round(n)}`);

export const IMPORTANCE_LABELS: Record<string, string> = { Info: 'INFO', Low: 'LOW', Medium: 'MEDIUM', High: 'HIGH', Critical: 'CRITICAL' };
