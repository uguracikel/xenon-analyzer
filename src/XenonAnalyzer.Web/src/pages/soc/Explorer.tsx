import { useMemo, useState } from 'react';
import { api, qs, type LogRow } from '../../api';
import { useApi } from '../../hooks';
import { Card, Chart, Drawer, Empty, ErrorBox, Loading, LogTable } from '../../components/all';
import { bytes, dt, num, KIND_LABELS } from '../../format';
import { useDeviceSelection } from '../../deviceSelection';
import type { AlertRow } from '../Alerts';

interface Facet { key: string; count: number }
interface Resp { facets: Record<string, Facet[]>; logs: LogRow[]; alerts: AlertRow[] }

const FACETS: { key: string; label: string }[] = [
  { key: 'kind', label: 'Olay' }, { key: 'threat', label: 'Tehdit' }, { key: 'src', label: 'Kaynak' }, { key: 'target', label: 'Hedef' },
  { key: 'who', label: 'Kullanıcı / bilgisayar' }, { key: 'country', label: 'Ülke' }, { key: 'device', label: 'Cihaz' },
];
const KIND_ORDER = ['None', 'AdminLoginFailed', 'AdminLoginSucceeded', 'VpnLoginFailed', 'VpnLoginSucceeded', 'VpnTunnelUp', 'VpnTunnelDown', 'ConfigChanged', 'IpsAttack', 'VirusDetected', 'WebBlocked', 'LocalDenied', 'IocMatch'];
const LVL: Record<string, string> = { Critical: 'Kritik', Warning: 'Uyarı', Info: 'Bilgi' };

export function Explorer({ params, nav }: { params: Record<string, string>; nav: (p: string, params?: Record<string, string>) => void }) {
  const [hours, setHours] = useState(24);
  const sel = useDeviceSelection();
  const [filters, setFilters] = useState<Record<string, string>>(() => {
    const f: Record<string, string> = {};
    Object.entries(params).forEach(([k, v]) => { if (k.startsWith('f.') && v) f[k.slice(2)] = v; });
    return f;
  });
  const [search, setSearch] = useState<Record<string, string>>({});
  const [tab, setTab] = useState<'logs' | 'alerts'>('logs');
  const [row, setRow] = useState<LogRow | null>(null);
  const [behavior, setBehavior] = useState<{ who?: string; ip?: string } | null>(params.who ? { who: params.who } : params.ip ? { ip: params.ip } : null);

  const query: Record<string, string | number | undefined> = { hours, device: sel.logDevices };
  Object.entries(filters).forEach(([k, v]) => (query['f.' + k] = v));
  Object.entries(search).forEach(([k, v]) => (query['s.' + k] = v || undefined));
  const { data, error, loading } = useApi<Resp>(`/api/explorer${qs(query)}`);

  const toggle = (k: string, v: string) => setFilters((f) => { const n = { ...f }; if (n[k] === v) delete n[k]; else n[k] = v; return n; });
  const label = (k: string, v: string) => (k === 'kind' ? KIND_LABELS[v] ?? v : v);
  const openRow = async (r: LogRow) => {
    setRow(r);
    try { setRow(await api.get<LogRow>(`/api/logs/${r.id}`)); } catch { /* ayrıntı yok */ }
  };

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Keşif ve Davranış</h2>
          <p className="muted">Güvenlik olaylarını olay türü, tehdit, kaynak, hedef, kullanıcı, ülke ve cihaza göre süzün; sütunlar birbirini daraltır. Bir kullanıcı veya IP için ◎ ile davranış panelini açın.</p>
        </div>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
          {sel.picker}
          <div className="seg">{[[1, '1 sa'], [24, '24 sa'], [168, '7 gün'], [720, '30 gün']].map(([h, l]) => <button key={h} type="button" className={hours === h ? 'on' : ''} onClick={() => setHours(h as number)}>{l}</button>)}</div>
        </div>
      </div>
      {Object.keys(filters).length > 0 && (
        <div className="filter-chips" style={{ marginBottom: 10 }}>
          {Object.entries(filters).map(([k, v]) => (
            <span key={k} className="chip">{FACETS.find((f) => f.key === k)?.label}: <b>{label(k, v)}</b><a onClick={() => toggle(k, v)}>✕</a></span>
          ))}
          <a className="muted small" onClick={() => setFilters({})}>Tümünü temizle</a>
        </div>
      )}
      {error ? <ErrorBox error={error} /> : !data ? <Loading /> : (
        <>
          <div className={`facets${loading ? ' busy' : ''}`}>
            {FACETS.map((f) => (
              <div key={f.key} className="facet">
                <div className="facet-head">{f.label} <span className="muted small">{num(data.facets[f.key]?.length)}</span></div>
                <input className="facet-search" placeholder="Ara…" value={search[f.key] ?? ''} onChange={(e) => setSearch({ ...search, [f.key]: e.target.value })} />
                <div className="facet-list">
                  {(data.facets[f.key] ?? []).map((x) => (
                    <div key={x.key} className={`facet-item${filters[f.key] === x.key ? ' on' : ''}`} onClick={() => toggle(f.key, x.key)} title={x.key}>
                      <span className="facet-key">{label(f.key, x.key)}</span>
                      <span className="facet-count">{num(x.count)}</span>
                      {(f.key === 'who' || (f.key === 'src' && /^(10|192\.168|172\.(1[6-9]|2\d|3[01]))\./.test(x.key))) && (
                        <a className="facet-beh" title="Davranış paneli" onClick={(e) => { e.stopPropagation(); setBehavior(f.key === 'who' ? { who: x.key } : { ip: x.key }); }}>◎</a>
                      )}
                    </div>
                  ))}
                  {(data.facets[f.key] ?? []).length === 0 && <div className="muted small" style={{ padding: 6 }}>—</div>}
                </div>
              </div>
            ))}
          </div>
          <Card title={
            <div className="seg small-seg">
              <button type="button" className={tab === 'logs' ? 'on' : ''} onClick={() => setTab('logs')}>Olaylar ({num(data.logs.length)})</button>
              <button type="button" className={tab === 'alerts' ? 'on' : ''} onClick={() => setTab('alerts')}>İlgili uyarılar ({num(data.alerts.length)})</button>
            </div>}>
            {tab === 'logs' ? (
              <LogTable rows={data.logs} onRowClick={openRow} onIpClick={(ip) => nav('ip', { ip })} columns={[
                { key: 'ts', label: 'Zaman' }, { key: 'importance', label: 'Önem' }, { key: 'eventKind', label: 'Olay' }, { key: 'srcIp', label: 'Kaynak', className: 'mono' },
                { key: 'srcCountry', label: 'Ülke' }, { key: 'dstIp', label: 'Hedef', className: 'mono' }, { key: 'user', label: 'Kullanıcı' }, { key: 'summary', label: 'Ayrıntı' },
              ]} />
            ) : data.alerts.length === 0 ? <Empty text="İlgili uyarı yok." /> : (
              <table className="logs compact"><thead><tr><th>Zaman</th><th>Seviye</th><th>Uyarı</th><th>Mesaj</th></tr></thead>
                <tbody>{data.alerts.map((a) => <tr key={a.id} className="clickable" onClick={() => nav('alerts', { rule: a.ruleId })}><td className="small">{dt(a.ts)}</td><td><span className={`lvl lvl-${a.level}`}>{LVL[a.level]}</span></td><td>{a.ruleName}</td><td className="small wrap">{a.message}</td></tr>)}</tbody></table>
            )}
          </Card>
        </>
      )}
      <Drawer row={row} onClose={() => setRow(null)} />
      {behavior && <BehaviorPanel who={behavior.who} ip={behavior.ip} device={sel.logDevices} onClose={() => setBehavior(null)} nav={nav} />}
    </>
  );
}

interface Profile {
  subject: string; events: number; sessions: number; sent: number; rcvd: number; first?: string; last?: string;
  loginOk: number; loginFailed: number; offHoursLogins: number; vpnLogins: number;
  apps: Facet[]; sites: Facet[]; services: Facet[]; countries: Facet[]; ips: Facet[]; securityKinds: Facet[]; threats: Facet[]; hours: { hour: number; count: number }[];
}
interface Beh { profile: Profile; patterns: string[]; alerts: AlertRow[]; asset?: { id: number; ip?: string; mac?: string; hostname?: string; os?: string; vendor?: string; who?: string } | null }

export function BehaviorPanel({ who, ip, device, onClose, nav }: { who?: string; ip?: string; device?: string; onClose: () => void; nav: (p: string, params?: Record<string, string>) => void }) {
  const [hours, setHours] = useState(168);
  const { data, error } = useApi<Beh>(`/api/behavior${qs({ who, ip, hours, device })}`);
  const chart = useMemo(() => data && ({
    tooltip: { trigger: 'axis' }, grid: { left: 36, right: 8, top: 8, bottom: 22 },
    xAxis: { type: 'category', data: data.profile.hours.map((h) => String(h.hour).padStart(2, '0')) }, yAxis: { type: 'value' },
    series: [{ type: 'bar', data: data.profile.hours.map((h) => ({ value: h.count, itemStyle: { color: h.hour < 8 || h.hour >= 19 ? '#f59e0b' : '#22d3ee' } })) }],
  }), [data]);
  const p = data?.profile;
  return (
    <div className="drawer-bg" onClick={onClose}>
      <aside className="drawer wide" onClick={(e) => e.stopPropagation()}>
        <header className="card-head">
          <h3>◎ Davranış: {who ?? ip}</h3>
          <div style={{ display: 'flex', gap: 8 }}>
            <div className="seg">{[[24, '24 sa'], [168, '7 gün'], [720, '30 gün']].map(([h, l]) => <button key={h} type="button" className={hours === h ? 'on' : ''} onClick={() => setHours(h as number)}>{l}</button>)}</div>
            <button className="btn ghost" type="button" onClick={onClose}>Kapat ✕</button>
          </div>
        </header>
        {error ? <ErrorBox error={error} /> : !data || !p ? <Loading /> : (
          <>
            {data.asset && <p className="muted small">Cihaz: {[data.asset.hostname, data.asset.ip, data.asset.os, data.asset.vendor, data.asset.mac].filter(Boolean).join(' · ')}
              {' '}<a onClick={() => nav('assets', { id: String(data.asset!.id) })}>envanterde aç →</a></p>}
            <div className="beh-section">
              <h4>Gözlemler ({data.patterns.length})</h4>
              <ul className="beh-patterns">{data.patterns.map((x, i) => <li key={i}>{x}</li>)}</ul>
            </div>
            <div className="beh-grid">
              <div className="beh-box"><div className="beh-num">{num(p.loginOk)}</div><div className="muted small">Başarılı giriş</div></div>
              <div className="beh-box"><div className={`beh-num ${p.loginFailed ? 'danger-text' : ''}`}>{num(p.loginFailed)}</div><div className="muted small">Başarısız giriş</div></div>
              <div className="beh-box"><div className={`beh-num ${p.offHoursLogins ? 'warn-text' : ''}`}>{num(p.offHoursLogins)}</div><div className="muted small">Mesai dışı giriş</div></div>
              <div className="beh-box"><div className="beh-num">{bytes(p.sent)}</div><div className="muted small">Gönderilen</div></div>
              <div className="beh-box"><div className="beh-num">{bytes(p.rcvd)}</div><div className="muted small">İndirilen</div></div>
              <div className="beh-box"><div className="beh-num">{num(p.events)}</div><div className="muted small">Log kaydı</div></div>
            </div>
            <h4>Saatlere göre etkinlik <span className="muted small">(turuncu: mesai dışı)</span></h4>
            {chart && <Chart option={chart} height={140} />}
            <div className="grid2 tight">
              <Bars title="En çok kullanılan uygulamalar" items={p.apps} />
              <Bars title="Bulut / yapay zekâ servisleri" items={p.services} />
              <Bars title="En çok ziyaret edilen siteler" items={p.sites} />
              <Bars title="Bağlandığı ülkeler" items={p.countries} />
              <Bars title={who ? 'Kullandığı IP adresleri' : 'Bu IP\'deki kullanıcılar'} items={p.ips} />
              <Bars title="Güvenlik olayları" items={p.securityKinds.map((k) => ({ key: KIND_LABELS[KIND_ORDER[Number(k.key)]] ?? k.key, count: k.count }))} />
            </div>
            {p.threats.length > 0 && <Bars title="İlişkili tehditler" items={p.threats} />}
            <h4>İlgili uyarılar ({data.alerts.length})</h4>
            {data.alerts.length === 0 ? <p className="muted">Yok.</p> : (
              <table className="logs compact"><tbody>{data.alerts.slice(0, 20).map((a) => <tr key={a.id}><td className="small">{dt(a.ts)}</td><td>{a.ruleName}</td><td className="small wrap">{a.message}</td></tr>)}</tbody></table>
            )}
            <p className="muted small" style={{ marginTop: 10 }}>Yalnızca FortiGate loglarında bulunan veriler gösterilir; yorum veya tahmin yapılmaz. İlk kayıt: {p.first ? dt(p.first) : '—'} · son kayıt: {p.last ? dt(p.last) : '—'}</p>
          </>
        )}
      </aside>
    </div>
  );
}

function Bars({ title, items }: { title: string; items: Facet[] }) {
  const max = Math.max(1, ...items.map((i) => i.count));
  return (
    <div className="beh-section">
      <h4>{title}</h4>
      {items.length === 0 ? <p className="muted small">—</p> : items.slice(0, 8).map((i) => (
        <div key={i.key} className="hbar" title={i.key}>
          <span className="hbar-key">{i.key}</span>
          <span className="hbar-track"><span className="hbar-fill" style={{ width: `${(i.count / max) * 100}%` }} /></span>
          <span className="hbar-val">{num(i.count)}</span>
        </div>
      ))}
    </div>
  );
}
