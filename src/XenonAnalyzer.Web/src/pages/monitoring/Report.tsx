import { useDeviceSelection } from '../../deviceSelection';
import { useApi } from '../../hooks';
import { Card, Loading } from '../../components/all';
import { bytes, dt, duration, num } from '../../format';
import { NoDevice, DeviceSections, logDevicesOf, type Overview } from './common';
import type { StateResp } from './WanLan';
import type { TrafficSummary } from '../Traffic';

interface Period { label: string; current: { avg?: number | null; max?: number | null; samples: number }; previous: { avg?: number | null } }
interface Dash { ipsAttacks: number; viruses: number; adminLoginFailed: number; vpnLoginFailed: number; localDenied: number; webBlocked: number; configChanged: number }

/** Yazdırılabilir cihaz raporu (tarayıcıdan PDF olarak kaydedilebilir). */
export function DeviceReport() {
  const sel = useDeviceSelection();

  if (!sel.devices) return <Loading />;
  if (sel.devices.length === 0) return <Card><NoDevice /></Card>;
  return (
    <>
      <div className="page-head no-print">
        <div><h2>Device Reports</h2><p className="muted">Günlük cihaz sağlık raporu. "Yazdır / PDF" ile PDF olarak kaydedin. Zamanlanmış PDF/Excel raporları sonraki sürümde.</p></div>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>{sel.picker}<button className="btn primary" onClick={() => window.print()} type="button">Yazdır / PDF</button></div>
      </div>
      <DeviceSections selected={sel.selected} render={(d) => <DeviceReportBody key={d.id} id={d.id} dev={d} />} />
    </>
  );
}

function DeviceReportBody({ id, dev }: { id: number; dev: Overview }) {
  void dev;
  const st = useApi<StateResp>(id ? `/api/monitoring/${id}/state` : null);
  const cpu = useApi<Period[]>(id ? `/api/monitoring/${id}/compare?key=cpu` : null);
  const mem = useApi<Period[]>(id ? `/api/monitoring/${id}/compare?key=mem` : null);
  const sec = useApi<Dash>(`/api/dashboard?hours=24&device=${encodeURIComponent(logDevicesOf(dev))}`);
  const traffic = useApi<TrafficSummary>(`/api/traffic?hours=24&device=${encodeURIComponent(logDevicesOf(dev))}`);
  const d = dev;
  const s = st.data?.state;
  const f = (v?: number | null) => (v == null ? '—' : `%${v.toFixed(1)}`);

  return (
    <>
      <div className="report">
        <h1>Günlük Firewall Sağlık Raporu</h1>
        <p>{d?.name} ({d?.host}) · {d?.model} · {d?.version} · seri {d?.serial} · Rapor zamanı: {dt(Date.now())}</p>
        <h3>Sistem</h3>
        <table className="kv"><tbody>
          <tr><th>Durum</th><td>{d?.online ? 'Çevrimiçi' : d?.notReady ?? 'Ulaşılamıyor'}</td></tr>
          <tr><th>CPU / RAM / Disk (anlık)</th><td>{f(d?.cpu)} / {f(d?.mem)} / {f(d?.disk)}</td></tr>
          <tr><th>Çalışma süresi</th><td>{d?.uptime == null ? 'kaynakta yok' : duration(d.uptime)}</td></tr>
          <tr><th>Aktif oturum</th><td>{num(d?.sessions)}</td></tr>
          <tr><th>HA</th><td>{d?.haMode ?? '—'}</td></tr>
        </tbody></table>
        <h3>Kaynak kullanımı (önceki dönemle)</h3>
        <table className="logs"><thead><tr><th>Dönem</th><th>CPU ort.</th><th>CPU en yüksek</th><th>RAM ort.</th><th>RAM en yüksek</th></tr></thead>
          <tbody>{(cpu.data ?? []).map((p, i) => <tr key={p.label}><td>{p.label}</td><td>{f(p.current.avg)} (önce {f(p.previous.avg)})</td><td>{f(p.current.max)}</td><td>{f(mem.data?.[i]?.current.avg)} (önce {f(mem.data?.[i]?.previous.avg)})</td><td>{f(mem.data?.[i]?.current.max)}</td></tr>)}</tbody></table>
        <h3>WAN / VPN</h3>
        <table className="logs"><thead><tr><th>Arayüz / tünel</th><th>Durum</th><th>Ayrıntı</th></tr></thead><tbody>
          {(s?.interfaces ?? []).filter((i) => i.role === 'wan').map((i) => <tr key={i.name}><td>WAN {i.name}</td><td>{i.link ? 'Bağlı' : i.link === false ? 'KOPUK' : '—'}</td><td>{i.ip ?? ''} {i.speedMbps ? `${i.speedMbps} Mbps` : ''}</td></tr>)}
          {(s?.ipsec ?? []).filter((t) => !t.parent).map((t) => <tr key={t.name}><td>IPsec {t.name}</td><td>{t.up ? 'Açık' : 'Kapalı'}</td><td>{t.remoteGateway} · ↓{bytes(t.rxBytes)} ↑{bytes(t.txBytes)}</td></tr>)}
        </tbody></table>
        <h3>Güvenlik olayları (son 24 saat, syslog)</h3>
        <table className="kv"><tbody>
          <tr><th>IPS saldırısı</th><td>{num(sec.data?.ipsAttacks)}</td></tr>
          <tr><th>Virüs</th><td>{num(sec.data?.viruses)}</td></tr>
          <tr><th>Başarısız admin / VPN girişi</th><td>{num(sec.data?.adminLoginFailed)} / {num(sec.data?.vpnLoginFailed)}</td></tr>
          <tr><th>Engellenen bağlantı / site</th><td>{num(sec.data?.localDenied)} / {num(sec.data?.webBlocked)}</td></tr>
          <tr><th>Yapılandırma değişikliği</th><td>{num(sec.data?.configChanged)}</td></tr>
        </tbody></table>
        <h3>Trafik (son 24 saat, syslog)</h3>
        <p>Toplam {bytes((traffic.data?.sent ?? 0) + (traffic.data?.received ?? 0))} (↓ {bytes(traffic.data?.received)} / ↑ {bytes(traffic.data?.sent)}), {num(traffic.data?.sessions)} oturum.</p>
        <table className="logs"><thead><tr><th>En çok trafik yapan IP</th><th>Kullanıcı</th><th>Trafik</th></tr></thead>
          <tbody>{(traffic.data?.topSources ?? []).slice(0, 10).map((t) => <tr key={t.key}><td>{t.key}</td><td>{t.extra ?? '—'}</td><td>{bytes(t.total)}</td></tr>)}</tbody></table>
        <p className="muted small">Bu rapordaki değerler FortiGate REST API (salt okunur) ve syslog kayıtlarından alınmıştır; kaynakta bulunmayan değerler "—" olarak gösterilir.</p>
      </div>
    </>
  );
}
