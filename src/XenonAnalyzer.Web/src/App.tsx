import { useCallback, useEffect, useMemo, useState } from 'react';
import { api, setUnauthorizedHandler, type Me } from './api';
import { Login } from './pages/Login';
import { Dashboard } from './pages/Dashboard';
import { Events, type EventsConfig } from './pages/Events';
import { Status } from './pages/Status';
import { Alerts } from './pages/Alerts';
import { Devices } from './pages/Devices';
import { Traffic } from './pages/Traffic';
import { Incidents } from './pages/Incidents';
import { MitreMatrix } from './pages/Mitre';
import { ThreatIntel } from './pages/ThreatIntel';
import { ShadowIt } from './pages/ShadowIt';
import { Assets } from './pages/Assets';
import { Playbooks } from './pages/Playbooks';
import { Reports } from './pages/Reports';
import { FgOverview } from './pages/monitoring/Overview';
import { CpuRam } from './pages/monitoring/CpuRam';
import { WanLan } from './pages/monitoring/WanLan';
import { MonVpn } from './pages/monitoring/Vpn';
import { Sessions } from './pages/monitoring/Sessions';
import { DeviceReport } from './pages/monitoring/Report';
import { Monitors } from './pages/noc/Monitors';
import { Topology } from './pages/noc/Topology';
import { Sla } from './pages/noc/Sla';
import { ThreatMap } from './pages/soc/ThreatMap';
import { Explorer as SocExplorer } from './pages/soc/Explorer';
import { EmailSecurity } from './pages/soc/Email';
import { Vulns } from './pages/soc/Vulns';
import { ConfigAudit } from './pages/soc/ConfigAudit';
import { Kb } from './pages/soc/Kb';
import { MyDashboards } from './pages/MyDashboards';
import { Admin } from './pages/Admin';
import { Loading } from './components/all';
import { useApi } from './hooks';

export type Page = 'dashboard' | 'alerts' | 'attacks' | 'logins' | 'scans' | 'vpn' | 'web' | 'explorer' | 'ip' | 'devices' | 'status'
  | 'fg' | 'cpuram' | 'wanlan' | 'monvpn' | 'sessions' | 'security' | 'traffic' | 'report'
  | 'incidents' | 'mitre' | 'intel' | 'shadow' | 'assets' | 'playbooks' | 'reports'
  | 'monitors' | 'topology' | 'sla' | 'threatmap' | 'discover' | 'email' | 'vulns' | 'confaudit' | 'kb' | 'mydash' | 'admin';
export type NavParams = Record<string, string | undefined>;
export type Nav = (page: Page, params?: Record<string, string | number | undefined>) => void;

const MENU: { page: Page; label: string; icon: string; section?: string; admin?: boolean }[] = [
  { page: 'mydash', label: 'Panolarım', icon: '▣', section: 'Panolar' },
  { page: 'fg', label: 'Genel Bakış', icon: '◉', section: 'FortiGate Monitoring' },
  { page: 'devices', label: 'Firewall Cihazları', icon: '🛡' },
  { page: 'cpuram', label: 'CPU / RAM', icon: '📈' },
  { page: 'wanlan', label: 'WAN / LAN', icon: '🌐' },
  { page: 'monvpn', label: 'VPN', icon: '🔒' },
  { page: 'sessions', label: 'Firewall Sessions', icon: '⇄' },
  { page: 'security', label: 'Security Events', icon: '⚠' },
  { page: 'traffic', label: 'Traffic Analyzer', icon: '📊' },
  { page: 'explorer', label: 'Syslog', icon: '☰' },
  { page: 'alerts', label: 'FortiGate Alerts', icon: '🔔' },
  { page: 'report', label: 'Device Reports', icon: '🖨' },
  { page: 'monitors', label: 'Cihaz İzleme', icon: '📟', section: 'NOC' },
  { page: 'topology', label: 'Topoloji', icon: '🕸' },
  { page: 'sla', label: 'SLA / Performans', icon: '⏱' },
  { page: 'incidents', label: 'Vakalar', icon: '🗂', section: 'SOC' },
  { page: 'threatmap', label: 'Tehdit Haritası', icon: '🗺' },
  { page: 'discover', label: 'Keşif ve Davranış', icon: '🔎' },
  { page: 'intel', label: 'Tehdit İstihbaratı', icon: '☣' },
  { page: 'mitre', label: 'MITRE ATT&CK', icon: '▦' },
  { page: 'shadow', label: 'Shadow IT / Yapay Zekâ', icon: '🤖' },
  { page: 'assets', label: 'Varlık Envanteri', icon: '💻' },
  { page: 'vulns', label: 'Zafiyetler', icon: '🩹' },
  { page: 'confaudit', label: 'Yapılandırma Denetimi', icon: '✅', admin: true },
  { page: 'email', label: 'E-posta Takibi', icon: '✉' },
  { page: 'playbooks', label: 'Otomasyon', icon: '⚡' },
  { page: 'reports', label: 'Raporlar', icon: '📄' },
  { page: 'kb', label: 'Bilgi Bankası', icon: '📘' },
  { page: 'dashboard', label: 'Güvenlik Özeti', icon: '◎', section: 'Log Analizi' },
  { page: 'attacks', label: 'Saldırılar (IPS)', icon: '⚔' },
  { page: 'logins', label: 'Giriş Denemeleri', icon: '🔑' },
  { page: 'scans', label: 'Taramalar', icon: '📡' },
  { page: 'vpn', label: 'VPN Olayları', icon: '🔐' },
  { page: 'web', label: 'Web Kullanımı', icon: '🌍' },
  { page: 'status', label: 'Sistem Durumu', icon: '⚙', section: 'Xenon' },
  { page: 'admin', label: 'Yönetim', icon: '👤' },
];

const CONFIGS: Partial<Record<Page, EventsConfig>> = {
  attacks: {
    title: 'Saldırılar (IPS)',
    description: 'FortiGate IPS motorunun tespit ettiği ve engellediği saldırılar.',
    kind: 'IpsAttack',
    columns: [
      { key: 'ts', label: 'Zaman' }, { key: 'severity', label: 'Şiddet' }, { key: 'attack', label: 'Saldırı' },
      { key: 'srcIp', label: 'Kaynak', className: 'mono' }, { key: 'srcCountry', label: 'Ülke' },
      { key: 'dstIp', label: 'Hedef', className: 'mono' }, { key: 'action', label: 'Aksiyon' },
    ],
    tops: [{ field: 'attack', label: 'Saldırı' }, { field: 'srcip', label: 'Kaynak IP' }, { field: 'srccountry', label: 'Ülke' }],
  },
  logins: {
    title: 'Giriş Denemeleri',
    description: 'Yönetim paneline ve VPN\'e yapılan başarısız giriş denemeleri. Aynı IP\'den çok sayıda deneme kaba kuvvet saldırısına işaret eder.',
    kind: 'AdminLoginFailed,VpnLoginFailed',
    columns: [
      { key: 'ts', label: 'Zaman' }, { key: 'eventKind', label: 'Olay' }, { key: 'srcIp', label: 'Kaynak', className: 'mono' },
      { key: 'srcCountry', label: 'Ülke' }, { key: 'user', label: 'Denenen kullanıcı' }, { key: 'reason', label: 'Neden' }, { key: 'summary', label: 'Ayrıntı' },
    ],
    tops: [{ field: 'srcip', label: 'Kaynak IP' }, { field: 'user', label: 'Kullanıcı adı' }, { field: 'srccountry', label: 'Ülke' }],
  },
  scans: {
    title: 'Taramalar ve Engellenen Bağlantılar',
    description: 'FortiGate\'in kendisine (yönetim, VPN ve diğer portlara) yapılıp engellenen bağlantılar.',
    kind: 'LocalDenied',
    columns: [
      { key: 'ts', label: 'Zaman' }, { key: 'srcIp', label: 'Kaynak', className: 'mono' }, { key: 'srcCountry', label: 'Ülke' },
      { key: 'dstPort', label: 'Port' }, { key: 'service', label: 'Servis' }, { key: 'action', label: 'Aksiyon' },
    ],
    tops: [{ field: 'srcip', label: 'Kaynak IP' }, { field: 'dstport', label: 'Port' }, { field: 'srccountry', label: 'Ülke' }],
  },
  vpn: {
    title: 'VPN',
    description: 'IPsec ve SSL-VPN bağlantıları, tünel açılış/kapanışları ve başarısız denemeler.',
    category: 'EventVpn',
    columns: [
      { key: 'ts', label: 'Zaman' }, { key: 'eventKind', label: 'Olay' }, { key: 'srcIp', label: 'Uzak IP', className: 'mono' },
      { key: 'srcCountry', label: 'Ülke' }, { key: 'user', label: 'Kullanıcı' }, { key: 'status', label: 'Durum' }, { key: 'summary', label: 'Ayrıntı' },
    ],
    tops: [{ field: 'remip', label: 'Uzak IP' }, { field: 'who', label: 'Kullanıcı / bilgisayar' }, { field: 'action', label: 'Aksiyon' }],
  },
  web: {
    title: 'Web Kullanımı',
    description: 'Web filtre kayıtları: ziyaret edilen ve engellenen siteler.',
    category: 'WebFilter',
    columns: [
      { key: 'ts', label: 'Zaman' }, { key: 'user', label: 'Kullanıcı' }, { key: 'srcIp', label: 'Kaynak', className: 'mono' },
      { key: 'hostname', label: 'Site' }, { key: 'catDesc', label: 'Kategori' }, { key: 'action', label: 'Aksiyon' },
    ],
    tops: [{ field: 'hostname', label: 'Site' }, { field: 'catdesc', label: 'Kategori' }, { field: 'who', label: 'Kullanıcı / bilgisayar' }],
  },
  explorer: { title: 'Syslog', description: 'FortiGate syslog kayıtlarında arama, filtreleme ve tarih aralığı.' },
  security: {
    title: 'Security Events',
    description: 'IPS, antivirüs, web filtre, engellenen bağlantılar, yetkisiz erişim ve başarısız oturum açma olayları — önem derecesine göre.',
    kind: 'IpsAttack,VirusDetected,WebBlocked,LocalDenied,AdminLoginFailed,VpnLoginFailed,AdminLoginSucceeded,ConfigChanged',
    columns: [
      { key: 'ts', label: 'Zaman' }, { key: 'importance', label: 'Önem' }, { key: 'eventKind', label: 'Olay' },
      { key: 'srcIp', label: 'Kaynak', className: 'mono' }, { key: 'srcCountry', label: 'Ülke' }, { key: 'user', label: 'Kullanıcı' },
      { key: 'summary', label: 'Ayrıntı' },
    ],
    tops: [{ field: 'srcip', label: 'Şüpheli IP' }, { field: 'srccountry', label: 'Ülke' }, { field: 'attack', label: 'Saldırı' }],
  },
};

function parseHash(): { page: Page; params: NavParams } {
  const h = window.location.hash.replace(/^#\/?/, '');
  const [p, q] = h.split('?');
  const page = (MENU.some((m) => m.page === p) || p === 'ip' ? p : 'fg') as Page;
  const params: NavParams = {};
  new URLSearchParams(q ?? '').forEach((v, k) => (params[k] = v));
  return { page, params };
}

export function App() {
  const [me, setMe] = useState<Me | null>(null);
  const [checking, setChecking] = useState(true);
  const [needsSetup, setNeedsSetup] = useState(false);
  const [route, setRoute] = useState(parseHash);
  const [theme, setTheme] = useState<string>(() => {
    try { return localStorage.getItem('xenon.theme') ?? 'dark'; } catch { return 'dark'; }
  });

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem('xenon.theme', theme); } catch { /* yok say */ }
  }, [theme]);

  useEffect(() => {
    setUnauthorizedHandler(() => setMe(null));
    (async () => {
      try {
        const s = await api.get<{ needsSetup: boolean }>('/api/setup/status');
        setNeedsSetup(s.needsSetup);
        if (!s.needsSetup) setMe(await api.get<Me>('/api/auth/me'));
      } catch {
        setMe(null);
      } finally {
        setChecking(false);
      }
    })();
    const onHash = () => setRoute(parseHash());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const nav: Nav = useCallback((page, params) => {
    const q = new URLSearchParams();
    Object.entries(params ?? {}).forEach(([k, v]) => v !== undefined && v !== '' && q.set(k, String(v)));
    window.location.hash = `/${page}${q.toString() ? '?' + q.toString() : ''}`;
  }, []);
  const navAny = useCallback((p: string, params?: Record<string, string>) => nav(p as Page, params), [nav]);

  const alertsInfo = useApi<{ unacknowledged: number }>(me ? '/api/alerts?limit=1&open=true' : null, 20_000);
  const openAlerts = alertsInfo.data?.unacknowledged ?? 0;

  const ipConfig = useMemo<EventsConfig>(() => ({
    title: `IP: ${route.params.ip ?? ''}`,
    description: 'Bu IP adresinin tüm kayıtları.',
    tops: [{ field: 'action', label: 'Aksiyon' }, { field: 'dstport', label: 'Hedef port' }, { field: 'attack', label: 'Saldırı' }],
  }), [route.params.ip]);

  if (checking) return <Loading />;
  if (!me) return <Login setupMode={needsSetup} onLogin={(m) => { setNeedsSetup(false); setMe(m); }} />;

  const content = route.page === 'dashboard' ? <Dashboard nav={nav} />
    : route.page === 'fg' ? <FgOverview />
    : route.page === 'cpuram' ? <CpuRam />
    : route.page === 'wanlan' ? <WanLan />
    : route.page === 'monvpn' ? <MonVpn />
    : route.page === 'sessions' ? <Sessions />
    : route.page === 'traffic' ? <Traffic />
    : route.page === 'report' ? <DeviceReport />
    : route.page === 'status' ? <Status />
    : route.page === 'alerts' ? <Alerts me={me} params={route.params as Record<string, string>} nav={navAny} />
    : route.page === 'incidents' ? <Incidents params={route.params as Record<string, string>} nav={navAny} />
    : route.page === 'mitre' ? <MitreMatrix nav={navAny} />
    : route.page === 'intel' ? <ThreatIntel isAdmin={me.role === 'admin'} nav={navAny} />
    : route.page === 'shadow' ? <ShadowIt nav={navAny} />
    : route.page === 'assets' ? <Assets nav={navAny} />
    : route.page === 'playbooks' ? <Playbooks isAdmin={me.role === 'admin'} />
    : route.page === 'reports' ? <Reports isAdmin={me.role === 'admin'} />
    : route.page === 'monitors' ? <Monitors isAdmin={me.role === 'admin'} params={route.params as Record<string, string>} nav={navAny} />
    : route.page === 'topology' ? <Topology nav={navAny} />
    : route.page === 'sla' ? <Sla nav={navAny} />
    : route.page === 'threatmap' ? <ThreatMap nav={navAny} />
    : route.page === 'discover' ? <SocExplorer params={route.params as Record<string, string>} nav={navAny} />
    : route.page === 'email' ? <EmailSecurity nav={navAny} />
    : route.page === 'vulns' ? <Vulns isAdmin={me.role === 'admin'} nav={navAny} />
    : route.page === 'confaudit' ? <ConfigAudit isAdmin={me.role === 'admin'} params={route.params as Record<string, string>} nav={navAny} />
    : route.page === 'kb' ? <Kb isAdmin={me.role === 'admin'} params={route.params as Record<string, string>} />
    : route.page === 'mydash' ? <MyDashboards nav={navAny} />
    : route.page === 'admin' ? <Admin me={me} params={route.params as Record<string, string>} />
    : route.page === 'devices' ? <Devices />
    : route.page === 'ip' ? <Events config={ipConfig} params={route.params} nav={nav} />
    : <Events config={CONFIGS[route.page]!} params={route.params} nav={nav} />;

  return (
    <div className="layout">
      <aside className="side">
        <div className="brand"><span className="logo">X</span> Xenon Analyzer</div>
        <nav>
          {MENU.filter((m) => !m.admin || me.role === 'admin').map((m) => (
            <div key={m.page} className="nav-item">
            {m.section && <div className="nav-section">{m.section}</div>}
            <a className={route.page === m.page ? 'on' : ''} onClick={() => nav(m.page)}>
              <span className="ico">{m.icon}</span>{m.label}
              {m.page === 'alerts' && openAlerts > 0 && <span className="badge">{openAlerts > 99 ? '99+' : openAlerts}</span>}
            </a>
            </div>
          ))}
        </nav>
        <div className="side-foot">
          <button className="btn ghost small" type="button" onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}>{theme === 'dark' ? '☀ Açık tema' : '☾ Koyu tema'}</button>
          <div className="muted small">{me.username} ({me.role === 'admin' ? 'yönetici' : 'izleyici'})</div>
          <button className="btn ghost small" type="button" onClick={async () => { await api.post('/api/auth/logout'); setMe(null); }}>Çıkış</button>
        </div>
      </aside>
      <main className="main" key={route.page + theme + JSON.stringify(route.params)}>{content}</main>
    </div>
  );
}
