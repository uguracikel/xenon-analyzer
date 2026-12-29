import { useMemo, useState } from 'react';
import { qs } from '../../api';
import { useApi } from '../../hooks';
import { Card, Chart, ErrorBox, Loading } from '../../components/all';
import { num, KIND_LABELS } from '../../format';
import { useDeviceSelection } from '../../deviceSelection';
import { countryCenter, ensureWorld, mapName } from '../../worldMap';
import { Kpi } from '../noc/Sla';

interface Country { country: string; direction: 'in' | 'out'; count: number; critical: number }
interface Ev { ts: string; kind: number; country?: string; ip?: string; target?: string; name?: string; severity?: string; direction: 'in' | 'out' }
const KINDS = ['None', 'AdminLoginFailed', 'AdminLoginSucceeded', 'VpnLoginFailed', 'VpnLoginSucceeded', 'VpnTunnelUp', 'VpnTunnelDown', 'ConfigChanged', 'IpsAttack', 'VirusDetected', 'WebBlocked', 'LocalDenied', 'IocMatch'];
const HOME = 'Turkey';
const esc = (s?: string | null) => (s ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const tf = new Intl.DateTimeFormat('tr-TR', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit' });

export function ThreatMap({ nav }: { nav: (p: string, params?: Record<string, string>) => void }) {
  const [hours, setHours] = useState(24);
  const [live, setLive] = useState(true);
  const sel = useDeviceSelection();
  const { data, error } = useApi<{ countries: Country[]; events: Ev[] }>(`/api/threatmap${qs({ hours, device: sel.logDevices, recent: 40 })}`, live ? 15_000 : undefined);

  const option = useMemo(() => {
    if (!data) return null;
    ensureWorld();
    const dark = document.documentElement.dataset.theme !== 'light';
    const home = countryCenter(HOME)!;
    const inbound = data.countries.filter((c) => c.direction === 'in' && c.country !== HOME);
    const outbound = data.countries.filter((c) => c.direction === 'out' && c.country !== HOME);
    const max = Math.max(1, ...data.countries.map((c) => c.count));
    const size = (n: number) => 6 + Math.sqrt(n / max) * 22;
    const pts = (list: Country[]) => list.map((c) => ({ c, p: countryCenter(c.country) })).filter((x) => x.p);
    const byMap = new Map<string, number>();
    for (const c of data.countries) byMap.set(mapName(c.country), (byMap.get(mapName(c.country)) ?? 0) + c.count);
    return {
      backgroundColor: 'transparent',
      tooltip: { trigger: 'item', formatter: (p: { seriesType: string; name: string; data?: { c?: Country; value?: number } }) => {
        if (p.data?.c) return `<b>${esc(p.data.c.country)}</b><br/>${p.data.c.direction === 'in' ? 'Gelen saldırı' : 'İçeriden zararlı adrese bağlantı'}: ${num(p.data.c.count)}<br/>Yüksek/kritik: ${num(p.data.c.critical)}`;
        return p.seriesType === 'map' && p.data?.value ? `${esc(p.name)}: ${num(p.data.value)} olay` : esc(p.name);
      } },
      visualMap: { show: false, min: 0, max, inRange: { color: dark ? ['#1e3a5f', '#7c2d12', '#be123c'] : ['#dbeafe', '#fdba74', '#e11d48'] }, seriesIndex: 0 },
      geo: { map: 'world', roam: true, zoom: 1.15, center: [20, 25], silent: true, itemStyle: { areaColor: dark ? '#13294b' : '#e2e8f0', borderColor: dark ? '#2b4c7e' : '#94a3b8' }, emphasis: { disabled: true } },
      series: [
        { type: 'map', map: 'world', geoIndex: 0, silent: true, data: Array.from(byMap.entries()).map(([name, value]) => ({ name, value })) },
        { name: 'Gelen', type: 'lines', zlevel: 2, effect: { show: true, period: 4, trailLength: 0.15, symbolSize: 4, color: '#fb7185' },
          lineStyle: { color: '#f43f5e', width: 1, opacity: 0.45, curveness: 0.25 },
          data: pts(inbound).map(({ c, p }) => ({ coords: [p!, home], c })) },
        { name: 'Giden', type: 'lines', zlevel: 2, effect: { show: true, period: 5, trailLength: 0.2, symbolSize: 4, color: '#fbbf24' },
          lineStyle: { color: '#f59e0b', width: 1.2, opacity: 0.6, curveness: -0.25 },
          data: pts(outbound).map(({ c, p }) => ({ coords: [home, p!], c })) },
        { name: 'Kaynak', type: 'effectScatter', coordinateSystem: 'geo', zlevel: 3, rippleEffect: { scale: 3, brushType: 'stroke' },
          data: pts(inbound).map(({ c, p }) => ({ name: c.country, value: [...p!, c.count], c, symbolSize: size(c.count) })),
          itemStyle: { color: '#f43f5e' }, label: { show: true, position: 'right', formatter: (p: { data: { c: Country } }) => (p.data.c.count / max > 0.15 ? p.data.c.country : ''), color: dark ? '#fecdd3' : '#9f1239', fontSize: 11 } },
        { name: 'Hedef', type: 'scatter', coordinateSystem: 'geo', zlevel: 3, symbol: 'diamond',
          data: pts(outbound).map(({ c, p }) => ({ name: c.country, value: [...p!, c.count], c, symbolSize: size(c.count) })), itemStyle: { color: '#f59e0b' } },
        { name: 'Merkez', type: 'effectScatter', coordinateSystem: 'geo', zlevel: 4, symbolSize: 14, rippleEffect: { scale: 4 },
          data: [{ name: 'FortiGate', value: home }], itemStyle: { color: '#22d3ee' }, label: { show: true, formatter: 'FortiGate', position: 'top', color: dark ? '#a5f3fc' : '#0e7490' } },
      ],
    };
  }, [data]);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const inbound = data.countries.filter((c) => c.direction === 'in');
  const outbound = data.countries.filter((c) => c.direction === 'out');
  const total = inbound.reduce((a, c) => a + c.count, 0);
  const crit = inbound.reduce((a, c) => a + c.critical, 0);

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Tehdit Haritası</h2>
          <p className="muted">Dışarıdan gelen saldırılar (IPS, engellenen bağlantı, giriş denemeleri, virüs) kaynak ülkeye göre; sarı çizgiler iç ağdan tehdit listesindeki adreslere giden bağlantılar. Ülke bilgisi FortiGate logundan gelir.</p>
        </div>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
          {sel.picker}
          <label className="check small"><input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} /> Canlı (15 sn)</label>
          <div className="seg">{[[1, '1 sa'], [24, '24 sa'], [168, '7 gün']].map(([h, l]) => <button key={h} type="button" className={hours === h ? 'on' : ''} onClick={() => setHours(h as number)}>{l}</button>)}</div>
        </div>
      </div>
      <div className="kpis">
        <Kpi label="Gelen saldırı olayı" value={num(total)} tone={total ? 'danger' : 'ok'} />
        <Kpi label="Yüksek / kritik IPS" value={num(crit)} tone={crit ? 'danger' : undefined} />
        <Kpi label="Saldırı kaynağı ülke" value={num(inbound.length)} />
        <Kpi label="Zararlı adrese giden bağlantı" value={num(outbound.reduce((a, c) => a + c.count, 0))} tone={outbound.length ? 'warn' : 'ok'} onClick={() => nav('intel')} />
      </div>
      <div className="map-wrap">
        <Card className="map-card">{option && <Chart option={option} height={560} onClick={(name) => nav('discover', { 'f.country': name })} />}</Card>
        <div className="map-feed">
          <div className="feed-head">Son olaylar</div>
          {data.events.length === 0 && <div className="muted small" style={{ padding: 10 }}>Bu aralıkta olay yok.</div>}
          {data.events.map((e, i) => (
            <div key={i} className={`feed-item ${e.direction}`} onClick={() => e.ip && nav('ip', { ip: e.ip })}>
              <div className="small muted">{tf.format(new Date(e.ts))} · {e.country ?? '—'}</div>
              <div className="feed-name">{e.name ?? KIND_LABELS[KINDS[e.kind]] ?? '—'}</div>
              <div className="small"><span className="mono">{e.ip}</span> → <span className="mono">{e.target ?? '—'}</span>
                {e.severity && <span className={`sev sev-${e.severity}`} style={{ marginLeft: 6 }}>{e.severity.toLocaleUpperCase('en-US')}</span>}</div>
            </div>
          ))}
        </div>
      </div>
      <div className="grid2">
        <Card title="Saldırı kaynağı ülkeler">
          <table className="top"><thead><tr><th>Ülke</th><th className="right">Olay</th><th className="right">Yüksek/kritik</th></tr></thead>
            <tbody>{[...inbound].sort((a, b) => b.count - a.count).slice(0, 15).map((c) => (
              <tr key={c.country} className="clickable" onClick={() => nav('discover', { 'f.country': c.country })}><td>{c.country}</td><td className="right">{num(c.count)}</td><td className="right">{num(c.critical)}</td></tr>))}</tbody></table>
        </Card>
        <Card title="Zararlı bağlantıların hedef ülkeleri">
          {outbound.length === 0 ? <p className="muted">Tehdit listesindeki adreslere giden bağlantı yok.</p> : (
            <table className="top"><thead><tr><th>Ülke</th><th className="right">Bağlantı</th></tr></thead>
              <tbody>{[...outbound].sort((a, b) => b.count - a.count).slice(0, 15).map((c) => <tr key={c.country}><td>{c.country}</td><td className="right">{num(c.count)}</td></tr>)}</tbody></table>
          )}
        </Card>
      </div>
    </>
  );
}
