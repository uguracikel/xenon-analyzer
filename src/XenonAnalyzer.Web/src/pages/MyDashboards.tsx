import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { api, qs, type Dashboard as DashData, type TopItem } from '../api';
import { useApi } from '../hooks';
import { Card, Chart, Empty, ErrorBox, Loading, TopList } from '../components/all';
import { ago, bytes, num } from '../format';
import { useDeviceSelection } from '../deviceSelection';
import { timeLabel, Gauge, type Overview } from './monitoring/common';
import { StatusDot, type Monitor } from './noc/Monitors';

interface Widget { id: string; type: string; title?: string | null; params?: Record<string, string> | null; size: number }
interface Dash { id: string; name: string; widgets: Widget[] }
type Nav = (p: string, params?: Record<string, string>) => void;

const FIELDS: Record<string, string> = {
  srcip: 'Kaynak IP', dstip: 'Hedef IP', srccountry: 'Kaynak ülke', attack: 'IPS saldırısı', virus: 'Virüs', hostname: 'Site', catdesc: 'Web kategorisi',
  who: 'Kullanıcı / bilgisayar', app: 'Uygulama', dstport: 'Hedef port', svc: 'Bulut servisi', action: 'Aksiyon', ioc: 'Tehdit listesi eşleşmesi',
};

/** Pano kartı kütüphanesi. */
const LIBRARY: { type: string; name: string; desc: string; size: number; params?: Record<string, string> }[] = [
  { type: 'alerts', name: 'Açık uyarılar', desc: 'Onaylanmamış uyarı sayısı ve son uyarılar', size: 1 },
  { type: 'incidents', name: 'Aktif vakalar', desc: 'Açık ve incelenen vakalar', size: 1 },
  { type: 'monitors', name: 'Cihaz durumu', desc: 'İzlenen cihazlar: çalışan / erişilemeyen', size: 1 },
  { type: 'fgHealth', name: 'FortiGate sağlığı', desc: 'CPU, RAM, WAN ve VPN durumu', size: 1 },
  { type: 'events', name: 'Olay zaman çizelgesi', desc: 'Toplam ve saldırı logları zaman içinde', size: 2, params: { hours: '24' } },
  { type: 'top', name: 'En çok (Top N)', desc: 'Seçilen alana göre en çok görülen değerler', size: 1, params: { field: 'srcip', hours: '24', kind: '' } },
  { type: 'countries', name: 'Saldırı kaynağı ülkeler', desc: 'Tehdit haritasının özeti', size: 1, params: { hours: '24' } },
  { type: 'shadow', name: 'Shadow IT / yapay zekâ', desc: 'Kategorilere göre yüklenen veri', size: 1, params: { hours: '24' } },
  { type: 'vuln', name: 'Zafiyet özeti', desc: 'KEV ve kritik açık sayıları', size: 1 },
  { type: 'sla', name: 'SLA özeti', desc: 'Ortalama erişilebilirlik, MTTA, MTTR', size: 1, params: { days: '7' } },
  { type: 'note', name: 'Not', desc: 'Serbest metin (nöbet listesi, telefonlar vb.)', size: 1, params: { text: '' } },
];

export function MyDashboards({ nav }: { nav: Nav }) {
  const { data, error } = useApi<{ dashboards: Dash[] }>('/api/dashboards');
  const [dashes, setDashes] = useState<Dash[] | null>(null);
  const [cur, setCur] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);
  const [picker, setPicker] = useState(false);
  const [saved, setSaved] = useState(true);
  const dragRef = useRef<string | null>(null);
  useEffect(() => {
    if (!data) return;
    const list = data.dashboards.length ? data.dashboards : [defaultDash()];
    setDashes(list);
    setCur((c) => c ?? list[0].id);
    if (!data.dashboards.length) setSaved(false);
  }, [data]);
  if (error) return <ErrorBox error={error} />;
  if (!dashes) return <Loading />;
  const d = dashes.find((x) => x.id === cur) ?? dashes[0];
  const update = (fn: (d: Dash) => Dash) => { setDashes(dashes.map((x) => (x.id === d.id ? fn(x) : x))); setSaved(false); };
  const save = async () => { await api.put('/api/dashboards', { dashboards: dashes }); setSaved(true); setEditing(false); };
  const addDash = () => { const n: Dash = { id: rid(), name: `Pano ${dashes.length + 1}`, widgets: [] }; setDashes([...dashes, n]); setCur(n.id); setEditing(true); setSaved(false); };
  const delDash = () => { if (dashes.length < 2 || !window.confirm(`"${d.name}" panosu silinsin mi?`)) return; const rest = dashes.filter((x) => x.id !== d.id); setDashes(rest); setCur(rest[0].id); setSaved(false); };
  const move = (from: string, to: string) => update((x) => {
    const w = [...x.widgets]; const a = w.findIndex((i) => i.id === from); const b = w.findIndex((i) => i.id === to);
    const [it] = w.splice(a, 1); w.splice(b, 0, it); return { ...x, widgets: w };
  });

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Panolarım</h2>
          <p className="muted">Kendi gösterge panelinizi oluşturun: kart kütüphanesinden ekleyin, sürükleyerek sıralayın, boyutlandırın. Panolar hesabınıza kaydedilir.</p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          {editing ? (
            <>
              <button className="btn ghost" type="button" onClick={() => setPicker(true)}>+ Kart ekle</button>
              <button className="btn ghost" type="button" onClick={addDash}>+ Yeni pano</button>
              {dashes.length > 1 && <button className="btn ghost danger" type="button" onClick={delDash}>Panoyu sil</button>}
              <button className="btn primary" type="button" onClick={save}>Kaydet</button>
            </>
          ) : <button className="btn ghost" type="button" onClick={() => setEditing(true)}>✎ Düzenle</button>}
          {!saved && !editing && <button className="btn primary" type="button" onClick={save}>Kaydet</button>}
        </div>
      </div>
      <div className="dash-tabs">
        {dashes.map((x) => (
          <button key={x.id} type="button" className={x.id === d.id ? 'on' : ''} onClick={() => setCur(x.id)}>
            {editing && x.id === d.id ? <input value={x.name} onChange={(e) => update((y) => ({ ...y, name: e.target.value }))} onClick={(e) => e.stopPropagation()} /> : x.name}
          </button>
        ))}
      </div>
      {d.widgets.length === 0 ? <Card><Empty text='Bu pano boş. "Düzenle" → "Kart ekle" ile başlayın.' /></Card> : (
        <div className="board">
          {d.widgets.map((w) => (
            <div key={w.id} className={`board-item span-${w.size}${editing ? ' editing' : ''}`}
              draggable={editing} onDragStart={() => (dragRef.current = w.id)} onDragOver={(e) => editing && e.preventDefault()}
              onDrop={(e) => { e.preventDefault(); if (dragRef.current) move(dragRef.current, w.id); dragRef.current = null; }}>
              {editing && (
                <div className="board-tools">
                  <button type="button" className="board-btn" title="Boyut" onClick={() => update((x) => ({ ...x, widgets: x.widgets.map((i) => (i.id === w.id ? { ...i, size: i.size === 3 ? 1 : i.size + 1 } : i)) }))}>⤢</button>
                  <button type="button" className="board-btn" title="Kaldır" onClick={() => update((x) => ({ ...x, widgets: x.widgets.filter((i) => i.id !== w.id) }))}>✕</button>
                </div>
              )}
              <WidgetView w={w} nav={nav} editing={editing} onParams={(p) => update((x) => ({ ...x, widgets: x.widgets.map((i) => (i.id === w.id ? { ...i, params: { ...(i.params ?? {}), ...p } } : i)) }))} />
            </div>
          ))}
        </div>
      )}
      {picker && (
        <div className="drawer-bg" onClick={() => setPicker(false)}>
          <aside className="drawer" onClick={(e) => e.stopPropagation()}>
            <header className="card-head"><h3>Kart kütüphanesi</h3><button className="btn ghost" type="button" onClick={() => setPicker(false)}>Kapat ✕</button></header>
            <div className="lib-list">
              {LIBRARY.map((l) => (
                <div key={l.type} className="lib-item" onClick={() => { update((x) => ({ ...x, widgets: [...x.widgets, { id: rid(), type: l.type, size: l.size, params: l.params ? { ...l.params } : null }] })); setPicker(false); }}>
                  <b>{l.name}</b><div className="muted small">{l.desc}</div>
                </div>
              ))}
            </div>
          </aside>
        </div>
      )}
    </>
  );
}

function rid() { return Math.random().toString(16).slice(2, 10); }

function defaultDash(): Dash {
  return {
    id: rid(), name: 'Genel', widgets: [
      { id: rid(), type: 'alerts', size: 1 }, { id: rid(), type: 'monitors', size: 1 }, { id: rid(), type: 'fgHealth', size: 1 },
      { id: rid(), type: 'events', size: 2, params: { hours: '24' } }, { id: rid(), type: 'incidents', size: 1 },
      { id: rid(), type: 'top', size: 1, params: { field: 'srcip', hours: '24', kind: 'IpsAttack,LocalDenied' } },
      { id: rid(), type: 'countries', size: 1, params: { hours: '24' } }, { id: rid(), type: 'vuln', size: 1 },
    ],
  };
}

function WidgetView({ w, nav, editing, onParams }: { w: Widget; nav: Nav; editing: boolean; onParams: (p: Record<string, string>) => void }) {
  const p = w.params ?? {};
  const hoursPick = (
    <select value={p.hours ?? '24'} onChange={(e) => onParams({ hours: e.target.value })}>
      <option value="1">1 sa</option><option value="24">24 sa</option><option value="168">7 gün</option><option value="720">30 gün</option>
    </select>
  );
  switch (w.type) {
    case 'alerts': return <AlertsW nav={nav} />;
    case 'incidents': return <IncidentsW nav={nav} />;
    case 'monitors': return <MonitorsW nav={nav} />;
    case 'fgHealth': return <FgW nav={nav} />;
    case 'events': return <EventsW hours={Number(p.hours ?? 24)} extra={editing && hoursPick} />;
    case 'top': return <TopW field={p.field ?? 'srcip'} hours={Number(p.hours ?? 24)} kind={p.kind} nav={nav} extra={editing && (
      <div style={{ display: 'flex', gap: 6 }}>
        <select value={p.field ?? 'srcip'} onChange={(e) => onParams({ field: e.target.value })}>{Object.entries(FIELDS).map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
        {hoursPick}
      </div>)} />;
    case 'countries': return <CountriesW hours={Number(p.hours ?? 24)} nav={nav} extra={editing && hoursPick} />;
    case 'shadow': return <ShadowW hours={Number(p.hours ?? 24)} nav={nav} extra={editing && hoursPick} />;
    case 'vuln': return <VulnW nav={nav} />;
    case 'sla': return <SlaW days={Number(p.days ?? 7)} nav={nav} />;
    case 'note': return (
      <Card title="Not">
        {editing ? <textarea className="note-edit" rows={6} value={p.text ?? ''} onChange={(e) => onParams({ text: e.target.value })} placeholder="Nöbetçi: ...  Hat arıza: ..." />
          : <div className="note-text">{(p.text ?? '').split('\n').map((l, i) => <p key={i}>{l || '\u00a0'}</p>)}</div>}
      </Card>);
    default: return <Card><Empty text={`Bilinmeyen kart: ${w.type}`} /></Card>;
  }
}

function W({ title, children, extra, onOpen }: { title: string; children: ReactNode; extra?: ReactNode; onOpen?: () => void }) {
  return <Card title={title} actions={<div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>{extra}{onOpen && <a className="muted small" onClick={onOpen}>aç →</a>}</div>}>{children}</Card>;
}

function AlertsW({ nav }: { nav: Nav }) {
  const { data } = useApi<{ rows: { id: number; ts: string; ruleName: string; level: string; message: string }[]; unacknowledged: number }>('/api/alerts?limit=6&open=true', 30_000);
  return (
    <W title="Açık uyarılar" onOpen={() => nav('alerts')}>
      {!data ? <Loading /> : <>
        <div className={`big-num ${data.unacknowledged ? 'danger-text' : 'ok-text'}`}>{num(data.unacknowledged)}</div>
        {data.rows.map((a) => <div key={a.id} className="mini-row"><span className={`lvl lvl-${a.level}`}>{a.level === 'Critical' ? 'K' : a.level === 'Warning' ? 'U' : 'B'}</span> {a.ruleName}<span className="muted small"> · {ago(a.ts)}</span></div>)}
      </>}
    </W>
  );
}

function IncidentsW({ nav }: { nav: Nav }) {
  const { data } = useApi<{ open: number; investigating: number; rows: { id: number; title: string; status: string; updated: string }[] }>('/api/incidents?status=active&limit=6', 30_000);
  return (
    <W title="Aktif vakalar" onOpen={() => nav('incidents')}>
      {!data ? <Loading /> : <>
        <div className="mini-kpis"><div><b className={data.open ? 'danger-text' : ''}>{num(data.open)}</b><span className="muted small">açık</span></div><div><b>{num(data.investigating)}</b><span className="muted small">inceleniyor</span></div></div>
        {data.rows.slice(0, 6).map((i) => <div key={i.id} className="mini-row clickable" onClick={() => nav('incidents', { id: String(i.id) })}>#{i.id} {i.title}</div>)}
      </>}
    </W>
  );
}

function MonitorsW({ nav }: { nav: Nav }) {
  const { data } = useApi<{ up: number; down: number; unknown: number; rows: { monitor: Monitor }[] }>('/api/noc/monitors', 20_000);
  return (
    <W title="Cihaz durumu" onOpen={() => nav('monitors')}>
      {!data ? <Loading /> : data.rows.length === 0 ? <Empty text="İzlenen cihaz yok." /> : <>
        <div className="mini-kpis"><div><b className="ok-text">{num(data.up)}</b><span className="muted small">çalışıyor</span></div><div><b className={data.down ? 'danger-text' : ''}>{num(data.down)}</b><span className="muted small">erişilemiyor</span></div></div>
        {data.rows.filter((r) => r.monitor.status === 'down').slice(0, 8).map((r) => (
          <div key={r.monitor.id} className="mini-row clickable" onClick={() => nav('monitors', { id: String(r.monitor.id) })}><StatusDot s="down" /> {r.monitor.name} <span className="muted small">· {r.monitor.lastChange ? ago(r.monitor.lastChange) : ''}</span></div>))}
        {data.down === 0 && <p className="muted small">Tüm cihazlar yanıt veriyor.</p>}
      </>}
    </W>
  );
}

function FgW({ nav }: { nav: Nav }) {
  const { data } = useApi<Overview[]>('/api/monitoring/overview', 30_000);
  return (
    <W title="FortiGate sağlığı" onOpen={() => nav('fg')}>
      {!data ? <Loading /> : data.length === 0 ? <Empty text="FortiGate yok." /> : data.map((d) => (
        <div key={d.id} className="mini-fg">
          <div><b>{d.name}</b> <span className={`pill ${d.online ? 'good' : d.online === false ? 'bad' : ''}`}>{d.online ? 'çevrimiçi' : d.online === false ? 'ulaşılamıyor' : 'bekleniyor'}</span>
            <span className="muted small"> · WAN {d.wanUp}/{d.wanTotal} · VPN {d.vpnUp}/{d.vpnTotal}</span></div>
          <div className="gauges two"><Gauge label="CPU" value={d.cpu} /><Gauge label="RAM" value={d.mem} /></div>
        </div>
      ))}
    </W>
  );
}

function EventsW({ hours, extra }: { hours: number; extra?: ReactNode }) {
  const sel = useDeviceSelection();
  const { data } = useApi<DashData>(`/api/dashboard${qs({ hours, device: sel.logDevices })}`, 60_000);
  const option = useMemo(() => data && ({
    tooltip: { trigger: 'axis' }, legend: { top: 0 }, grid: { left: 50, right: 10, top: 30, bottom: 24 },
    xAxis: { type: 'category', data: data.timeline.map((t) => timeLabel(t.ts, hours)) }, yAxis: { type: 'value' },
    series: [{ name: 'Tüm loglar', type: 'line', smooth: true, showSymbol: false, areaStyle: { opacity: 0.15 }, data: data.timeline.map((t) => t.count) },
      { name: 'Saldırı / engelleme', type: 'line', smooth: true, showSymbol: false, data: data.attackTimeline.map((t) => t.count), itemStyle: { color: '#f43f5e' } }],
  }), [data, hours]);
  return <W title="Olay zaman çizelgesi" extra={extra}>{option ? <Chart option={option} height={220} /> : <Loading />}</W>;
}

function TopW({ field, hours, kind, nav, extra }: { field: string; hours: number; kind?: string; nav: Nav; extra?: ReactNode }) {
  const sel = useDeviceSelection();
  const { data } = useApi<TopItem[]>(`/api/top/${field}${qs({ hours, kind: kind || undefined, device: sel.logDevices, limit: 8 })}`, 60_000);
  return (
    <W title={`En çok: ${FIELDS[field] ?? field}`} extra={extra}>
      {!data ? <Loading /> : <TopList items={data} keyLabel={FIELDS[field] ?? field} onSelect={(v) => nav('discover', field === 'srcip' ? { 'f.src': v } : field === 'who' ? { 'f.who': v } : field === 'srccountry' ? { 'f.country': v } : {})} />}
    </W>
  );
}

function CountriesW({ hours, nav, extra }: { hours: number; nav: Nav; extra?: ReactNode }) {
  const { data } = useApi<{ countries: { country: string; direction: string; count: number }[] }>(`/api/threatmap?hours=${hours}&recent=1`, 60_000);
  const items = (data?.countries ?? []).filter((c) => c.direction === 'in').sort((a, b) => b.count - a.count).slice(0, 8).map((c) => ({ key: c.country, count: c.count }));
  return <W title="Saldırı kaynağı ülkeler" extra={extra} onOpen={() => nav('threatmap')}>{!data ? <Loading /> : <TopList items={items} keyLabel="Ülke" onSelect={(v) => nav('discover', { 'f.country': v })} />}</W>;
}

function ShadowW({ hours, nav, extra }: { hours: number; nav: Nav; extra?: ReactNode }) {
  const { data } = useApi<{ labels: Record<string, string>; categories: { category: string; sent: number; users: number }[] }>(`/api/shadow?hours=${hours}`, 120_000);
  return (
    <W title="Shadow IT / yapay zekâ" extra={extra} onOpen={() => nav('shadow')}>
      {!data ? <Loading /> : data.categories.length === 0 ? <Empty /> : data.categories.map((c) => (
        <div key={c.category} className="mini-row"><b>{data.labels[c.category] ?? c.category}</b><span className="muted small"> · ↑ {bytes(c.sent)} · {num(c.users)} kişi</span></div>))}
    </W>
  );
}

function VulnW({ nav }: { nav: Nav }) {
  const { data } = useApi<{ versions: Record<string, { cves: { kev: boolean; cvss?: number | null }[] }>; eol: unknown[]; lastCheck?: string }>('/api/vuln', 300_000);
  const all = data ? Object.values(data.versions).flatMap((v) => v.cves) : [];
  return (
    <W title="Zafiyetler" onOpen={() => nav('vulns')}>
      {!data ? <Loading /> : <div className="mini-kpis">
        <div><b className={all.some((c) => c.kev) ? 'danger-text' : 'ok-text'}>{num(all.filter((c) => c.kev).length)}</b><span className="muted small">KEV</span></div>
        <div><b>{num(all.filter((c) => (c.cvss ?? 0) >= 9).length)}</b><span className="muted small">kritik</span></div>
        <div><b>{num(data.eol.length)}</b><span className="muted small">eski işletim sistemi</span></div>
      </div>}
    </W>
  );
}

function SlaW({ days, nav }: { days: number; nav: Nav }) {
  const { data } = useApi<{ monitors: { uptime?: number | null }[]; incidents: { mttaMinutes?: number | null; mttrMinutes?: number | null } }>(`/api/noc/sla?days=${days}`, 300_000);
  const m = data?.monitors.filter((x) => x.uptime != null) ?? [];
  const avg = m.length ? m.reduce((a, x) => a + (x.uptime ?? 0), 0) / m.length : null;
  const f = (v?: number | null) => (v == null ? '—' : v < 60 ? `${Math.round(v)} dk` : `${(v / 60).toFixed(1)} sa`);
  return (
    <W title={`SLA (${days} gün)`} onOpen={() => nav('sla')}>
      {!data ? <Loading /> : <div className="mini-kpis">
        <div><b>{avg == null ? '—' : `%${avg.toFixed(2)}`}</b><span className="muted small">erişilebilirlik</span></div>
        <div><b>{f(data.incidents.mttaMinutes)}</b><span className="muted small">MTTA</span></div>
        <div><b>{f(data.incidents.mttrMinutes)}</b><span className="muted small">MTTR</span></div>
      </div>}
    </W>
  );
}
