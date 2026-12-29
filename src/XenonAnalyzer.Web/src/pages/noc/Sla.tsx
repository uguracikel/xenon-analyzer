import { useMemo, useState } from 'react';
import { useApi } from '../../hooks';
import { Card, Chart, Empty, ErrorBox, Loading } from '../../components/all';
import { num } from '../../format';
import { TYPE_ICON } from './Monitors';

interface MonRow { id: number; name: string; host: string; deviceType?: string; group?: string; status?: string; uptime?: number | null; checks: number; avgLatency?: number | null; outages: number; downtimeMinutes: number; mttrMinutes?: number | null; longestMinutes?: number | null }
interface Resp {
  monitors: MonRow[];
  incidents: { total: number; resolved: number; mttaMinutes?: number | null; mttrMinutes?: number | null; escalated: number; daily: { day: string; opened: number; closed: number }[]; bySeverity: { severity: string; count: number; mttrMinutes?: number | null }[] };
  alerts: { total: number; acknowledged: number; daily: { day: string; count: number }[]; noisyRules: { key: string; count: number }[]; noisyKeys: { key: string; count: number }[] };
}

export function minutes(m?: number | null) {
  if (m == null) return '—';
  if (m < 1) return `${Math.round(m * 60)} sn`;
  if (m < 60) return `${Math.round(m)} dk`;
  if (m < 60 * 24) return `${Math.floor(m / 60)} sa ${Math.round(m % 60)} dk`;
  return `${Math.floor(m / 1440)} gün ${Math.round((m % 1440) / 60)} sa`;
}
const SEV: Record<string, string> = { Critical: 'Kritik', Warning: 'Uyarı', Info: 'Bilgi' };

export function Sla({ nav }: { nav: (p: string, params?: Record<string, string>) => void }) {
  const [days, setDays] = useState(30);
  const [target, setTarget] = useState(99.5);
  const { data, error } = useApi<Resp>(`/api/noc/sla?days=${days}`, 60_000);
  const incChart = useMemo(() => data && ({
    tooltip: { trigger: 'axis' }, legend: { top: 0 }, grid: { left: 40, right: 10, top: 30, bottom: 26 },
    xAxis: { type: 'category', data: data.incidents.daily.map((d) => d.day.slice(5)) }, yAxis: { type: 'value', minInterval: 1 },
    series: [{ name: 'Açılan', type: 'bar', data: data.incidents.daily.map((d) => d.opened), itemStyle: { color: '#f59e0b' } },
      { name: 'Kapanan', type: 'bar', data: data.incidents.daily.map((d) => d.closed), itemStyle: { color: '#10b981' } }],
  }), [data]);
  const alertChart = useMemo(() => data && ({
    tooltip: { trigger: 'axis' }, grid: { left: 40, right: 10, top: 10, bottom: 26 },
    xAxis: { type: 'category', data: data.alerts.daily.map((d) => d.day.slice(5)) }, yAxis: { type: 'value', minInterval: 1 },
    series: [{ name: 'Uyarı', type: 'line', areaStyle: { opacity: 0.2 }, smooth: true, data: data.alerts.daily.map((d) => d.count), itemStyle: { color: '#22d3ee' } }],
  }), [data]);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const measured = data.monitors.filter((m) => m.uptime != null);
  const avg = measured.length ? measured.reduce((a, m) => a + (m.uptime ?? 0), 0) / measured.length : null;
  const below = measured.filter((m) => (m.uptime ?? 100) < target);
  const downtime = data.monitors.reduce((a, m) => a + m.downtimeMinutes, 0);
  return (
    <>
      <div className="page-head">
        <div>
          <h2>SLA ve Performans</h2>
          <p className="muted">Cihazların erişilebilirlik oranı, kesinti sayısı ve süreleri; vakalarda ilk müdahale (MTTA) ve çözüm (MTTR) süreleri; uyarı hacmi ve en gürültülü kurallar.</p>
        </div>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
          <label className="muted small">Hedef %<input type="number" step="0.1" value={target} onChange={(e) => setTarget(Number(e.target.value) || 99.5)} style={{ width: 70, marginLeft: 6 }} /></label>
          <div className="seg">{[[7, '7 gün'], [30, '30 gün'], [90, '90 gün']].map(([d, l]) => <button key={d} type="button" className={days === d ? 'on' : ''} onClick={() => setDays(d as number)}>{l}</button>)}</div>
        </div>
      </div>
      <div className="kpis">
        <Kpi label="Ortalama erişilebilirlik" value={avg == null ? '—' : `%${avg.toLocaleString('tr-TR', { maximumFractionDigits: 2 })}`} tone={avg != null && avg < target ? 'danger' : 'ok'} />
        <Kpi label={`Hedefin (%${target}) altında`} value={`${below.length} cihaz`} tone={below.length ? 'warn' : 'ok'} />
        <Kpi label="Toplam kesinti süresi" value={minutes(downtime)} />
        <Kpi label="İlk müdahale (MTTA)" value={minutes(data.incidents.mttaMinutes)} />
        <Kpi label="Çözüm süresi (MTTR)" value={minutes(data.incidents.mttrMinutes)} />
        <Kpi label="Vakalar (çözülen / toplam)" value={`${num(data.incidents.resolved)} / ${num(data.incidents.total)}`} />
        <Kpi label="Eskale edilen vaka" value={num(data.incidents.escalated)} tone={data.incidents.escalated ? 'warn' : undefined} />
        <Kpi label="Uyarılar (onaylanan)" value={`${num(data.alerts.total)} (${num(data.alerts.acknowledged)})`} />
      </div>
      <Card title="Cihaz erişilebilirliği">
        {data.monitors.length === 0 ? <Empty text="İzlenen cihaz yok. Cihaz İzleme sayfasından ekleyin." /> : (
          <div className="table-wrap">
            <table className="logs">
              <thead><tr><th>Cihaz</th><th>Grup</th><th className="right">Erişilebilirlik</th><th style={{ width: 160 }}></th><th className="right">Kesinti</th><th className="right">Toplam kesinti</th><th className="right">Ort. onarım (MTTR)</th><th className="right">En uzun</th><th className="right">Ort. gecikme</th></tr></thead>
              <tbody>
                {[...data.monitors].sort((a, b) => (a.uptime ?? 101) - (b.uptime ?? 101)).map((m) => (
                  <tr key={m.id} className="clickable" onClick={() => nav('monitors', { id: String(m.id) })}>
                    <td>{TYPE_ICON[m.deviceType ?? 'other']} <b>{m.name}</b> <span className="muted small mono">{m.host}</span></td>
                    <td className="small">{m.group ?? '—'}</td>
                    <td className={`right ${m.uptime == null ? 'muted' : m.uptime < target ? 'danger-text' : 'ok-text'}`}>{m.uptime == null ? 'ölçüm yok' : `%${m.uptime.toLocaleString('tr-TR', { maximumFractionDigits: 3 })}`}</td>
                    <td><div className="gauge-bar"><div className={`gauge-fill ${m.uptime != null && m.uptime < target ? 'crit' : 'ok'}`} style={{ width: `${m.uptime ?? 0}%` }} /></div></td>
                    <td className="right">{m.outages}</td>
                    <td className="right">{minutes(m.downtimeMinutes || null)}</td>
                    <td className="right">{minutes(m.mttrMinutes)}</td>
                    <td className="right">{minutes(m.longestMinutes)}</td>
                    <td className="right">{m.avgLatency != null ? `${Math.round(m.avgLatency)} ms` : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <div className="grid2">
        <Card title="Vakalar: açılan / kapanan">{data.incidents.daily.length === 0 ? <Empty /> : incChart && <Chart option={incChart} height={220} />}
          {data.incidents.bySeverity.length > 0 && (
            <table className="top" style={{ marginTop: 8 }}><thead><tr><th>Önem</th><th className="right">Vaka</th><th className="right">Ort. çözüm</th></tr></thead>
              <tbody>{data.incidents.bySeverity.map((b) => <tr key={b.severity}><td>{SEV[b.severity] ?? b.severity}</td><td className="right">{num(b.count)}</td><td className="right">{minutes(b.mttrMinutes)}</td></tr>)}</tbody></table>
          )}
        </Card>
        <Card title="Uyarı hacmi">{data.alerts.daily.length === 0 ? <Empty /> : alertChart && <Chart option={alertChart} height={160} />}
          <div className="grid2 tight">
            <table className="top"><thead><tr><th>En gürültülü kurallar</th><th className="right">Sayı</th></tr></thead>
              <tbody>{data.alerts.noisyRules.map((r) => <tr key={r.key}><td>{r.key}</td><td className="right">{num(r.count)}</td></tr>)}</tbody></table>
            <table className="top"><thead><tr><th>En çok uyarı üreten kaynaklar</th><th className="right">Sayı</th></tr></thead>
              <tbody>{data.alerts.noisyKeys.map((r) => <tr key={r.key}><td className="mono">{r.key}</td><td className="right">{num(r.count)}</td></tr>)}</tbody></table>
          </div>
        </Card>
      </div>
    </>
  );
}

export function Kpi({ label, value, tone, onClick }: { label: string; value: string; tone?: 'ok' | 'warn' | 'danger'; onClick?: () => void }) {
  return (
    <div className={`kpi ${tone ?? ''}${onClick ? ' clickable' : ''}`} onClick={onClick}>
      <div className="kpi-value">{value}</div>
      <div className="kpi-label">{label}</div>
    </div>
  );
}
