import { useEffect, useState, type ReactNode } from 'react';
import { useApi } from '../../hooks';

export interface Overview {
  id: number; name: string; host: string; syslogSource?: string; model?: string; version?: string; serial?: string; hostname?: string;
  notReady?: string | null; monitorEnabled: boolean; online?: boolean | null; lastSuccess?: string | null; lastError?: string | null;
  cpu?: number | null; mem?: number | null; disk?: number | null; sessions?: number | null; setupRate?: number | null; uptime?: number | null;
  tempMax?: number | null; haMode?: string | null; haMembers?: number | null; wanUp: number; wanTotal: number; vpnUp: number; vpnTotal: number;
  dialupUp?: number | null; sslUsers?: number | null; syslog?: { count: number; lastSeen: string } | null;
}

/** Cihaz seçici: seçim tarayıcıda hatırlanır. */
export function useDevice(): [Overview[] | null, number | null, ReactNode] {
  const { data } = useApi<Overview[]>('/api/monitoring/overview', 30_000);
  const [id, setId] = useState<number | null>(() => {
    try { const v = localStorage.getItem('xenon.device'); return v ? Number(v) : null; } catch { return null; }
  });
  useEffect(() => {
    if (data && data.length > 0 && (id == null || !data.some((d) => d.id === id))) setId(data[0].id);
  }, [data, id]);
  const set = (v: number) => { setId(v); try { localStorage.setItem('xenon.device', String(v)); } catch { /* yok */ } };
  const picker = data && data.length > 1 ? (
    <select value={id ?? ''} onChange={(e) => set(Number(e.target.value))}>
      {data.map((d) => <option key={d.id} value={d.id}>{d.name} ({d.host})</option>)}
    </select>
  ) : data && data.length === 1 ? <span className="muted">{data[0].name} ({data[0].host})</span> : null;
  return [data, id, picker];
}

export function Gauge({ label, value, warn = 75, crit = 90, suffix = '%' }: { label: string; value?: number | null; warn?: number; crit?: number; suffix?: string }) {
  const v = value ?? null;
  const tone = v == null ? '' : v >= crit ? 'crit' : v >= warn ? 'warn' : 'ok';
  return (
    <div className="gauge">
      <div className="gauge-head"><span className="muted small">{label}</span><b>{v == null ? 'yok' : `${Math.round(v)}${suffix}`}</b></div>
      <div className="gauge-bar"><div className={`gauge-fill ${tone}`} style={{ width: `${Math.min(100, Math.max(0, v ?? 0))}%` }} /></div>
    </div>
  );
}

export function StatusPill({ d }: { d: Overview }) {
  if (d.notReady) return <span className="pill">Hazır değil</span>;
  if (!d.monitorEnabled) return <span className="pill">İzleme kapalı</span>;
  if (d.online === true) return <span className="pill good">Çevrimiçi</span>;
  if (d.online === false) return <span className="pill bad">Ulaşılamıyor</span>;
  return <span className="pill">Bekleniyor</span>;
}

export function NoDevice() {
  return (
    <div className="empty">
      Henüz izlenen FortiGate yok. <a href="#/devices">Firewall Cihazları</a> sayfasından cihaz ekleyip salt okunur API bağlantısını kurun.
    </div>
  );
}

export function Hours({ hours, set }: { hours: number; set: (h: number) => void }) {
  const opts: [number, string][] = [[6, '6 sa'], [24, '24 sa'], [168, '7 gün'], [720, '30 gün']];
  return (
    <div className="seg">
      {opts.map(([h, l]) => <button key={h} className={h === hours ? 'on' : ''} onClick={() => set(h)} type="button">{l}</button>)}
    </div>
  );
}

export function timeLabel(ts: number, hours: number) {
  const d = new Date(ts);
  return hours > 48
    ? d.toLocaleDateString('tr-TR', { day: '2-digit', month: '2-digit' }) + ' ' + d.toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' })
    : d.toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' });
}

export type Series = Record<string, { ts: number; value: number }[]>;

/** Birden fazla metrik serisinden ECharts çizgi grafiği seçeneği üretir. */
export function lineOption(series: Series, names: Record<string, string>, hours: number, yName = '', fmt?: (v: number) => string, step = false) {
  const ts = Array.from(new Set(Object.values(series).flatMap((s) => s.map((p) => p.ts)))).sort((a, b) => a - b);
  return {
    tooltip: { trigger: 'axis', valueFormatter: fmt ? (v: number) => fmt(v) : undefined },
    legend: { top: 0 },
    grid: { left: 64, right: 20, top: 36, bottom: 30 },
    xAxis: { type: 'category', data: ts.map((t) => timeLabel(t, hours)) },
    yAxis: { type: 'value', name: yName, minInterval: step ? 1 : undefined, ...(fmt ? { axisLabel: { formatter: (v: number) => fmt(v) } } : {}) },
    series: Object.entries(series).map(([k, pts]) => {
      const m = new Map(pts.map((p) => [p.ts, p.value]));
      return { name: names[k] ?? k, type: 'line', smooth: !step, step: step ? 'end' : undefined, showSymbol: false, data: ts.map((t) => m.get(t) ?? null) };
    }),
  };
}

/** Seçili her cihaz için içeriği çizer; birden fazla cihazda her bölümün başına cihaz adı konur. */
export function DeviceSections({ selected, render }: { selected: Overview[]; render: (d: Overview) => ReactNode }) {
  if (selected.length === 1) return <>{render(selected[0])}</>;
  return (
    <>
      {selected.map((d) => (
        <section key={d.id} className="dev-section">
          <h3 className="dev-title">🛡 {d.name} <span className="mono muted small">{d.host}</span></h3>
          {render(d)}
        </section>
      ))}
    </>
  );
}

/** Bir cihazın syslog kayıtlarını seçen "device" parametresi. */
export const logDevicesOf = (d: Overview) => Array.from(new Set([d.syslogSource || d.host, d.hostname].filter(Boolean) as string[])).join(',');
