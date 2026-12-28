import { useMemo, useState } from 'react';
import { Card, Chart, Empty, ErrorBox, Loading } from '../components/all';
import { useApi } from '../hooks';
import { bytes, num } from '../format';
import { Hours, timeLabel } from './monitoring/common';
import { Board } from '../components/Board';
import { useDeviceSelection } from '../deviceSelection';
import { qs } from '../api';

export interface TrafficTop { key: string; sent: number; received: number; sessions: number; extra?: string | null; total: number }
export interface TrafficSummary {
  sessions: number; sent: number; received: number;
  timeline: { ts: number; sent: number; received: number; sessions: number }[];
  topSources: TrafficTop[]; topDestinations: TrafficTop[]; topPorts: TrafficTop[]; topProtocols: TrafficTop[];
  topApps: TrafficTop[]; topInterfaces: TrafficTop[]; topUsers: TrafficTop[];
}

export function Traffic() {
  const [hours, setHours] = useState(24);
  const sel = useDeviceSelection();
  const { data, error } = useApi<TrafficSummary>(`/api/traffic${qs({ hours, device: sel.logDevices })}`, 60_000);

  const tl = useMemo(() => data && {
    tooltip: { trigger: 'axis', valueFormatter: (v: number) => bytes(v) },
    legend: { top: 0 },
    grid: { left: 70, right: 20, top: 36, bottom: 30 },
    xAxis: { type: 'category', data: data.timeline.map((b) => timeLabel(b.ts, hours)) },
    yAxis: { type: 'value', axisLabel: { formatter: (v: number) => bytes(v) } },
    series: [
      { name: 'İndirilen (alınan)', type: 'bar', stack: 't', data: data.timeline.map((b) => b.received), itemStyle: { color: '#22d3ee' } },
      { name: 'Yüklenen (gönderilen)', type: 'bar', stack: 't', data: data.timeline.map((b) => b.sent), itemStyle: { color: '#818cf8' } },
    ],
  }, [data, hours]);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Traffic Analyzer</h2>
          <p className="muted">FortiGate'in "traffic/forward" syslog kayıtlarından (oturum kapanışında raporlanan bayt değerleri). Kaynakta olmayan veri gösterilmez.</p>
        </div>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>{sel.picker}<Hours hours={hours} set={setHours} /></div>
      </div>
      <div className="stats">
        <div className="stat info"><span className="stat-value">{bytes(data.sent + data.received)}</span><span className="stat-label">Toplam trafik</span></div>
        <div className="stat"><span className="stat-value">{bytes(data.received)}</span><span className="stat-label">İndirilen</span></div>
        <div className="stat"><span className="stat-value">{bytes(data.sent)}</span><span className="stat-label">Yüklenen</span></div>
        <div className="stat"><span className="stat-value">{num(data.sessions)}</span><span className="stat-label">Oturum</span></div>
      </div>
      <Card title={hours <= 26 ? 'Saatlik kullanım' : hours <= 192 ? '3 saatlik kullanım' : 'Günlük kullanım'}>
        {data.sessions === 0 ? <Empty text="Bu aralıkta trafik logu yok. FortiGate'te 'forward-traffic' syslog filtresinin açık olduğundan emin olun." /> : tl && <Chart option={tl} height={280} />}
      </Card>
      <Board id="traffic" items={[
        { key: 'sources', node: <TopCard title="En çok trafik yapan IP'ler" items={data.topSources} keyLabel="Kaynak IP" extra="Kullanıcı / PC" /> },
        { key: 'users', node: <TopCard title="En çok trafik yapan kullanıcılar / bilgisayarlar" items={data.topUsers} keyLabel="Kullanıcı / bilgisayar" extra="Tür" /> },
        { key: 'dest', node: <TopCard title="En çok gidilen hedefler" items={data.topDestinations} keyLabel="Hedef" extra="Ülke" /> },
        { key: 'ports', node: <TopCard title="Port bazlı trafik" items={data.topPorts} keyLabel="Port" extra="Servis" /> },
        { key: 'apps', node: <TopCard title="Uygulamalar" items={data.topApps} keyLabel="Uygulama" extra="Kategori" /> },
        { key: 'ifaces', node: <TopCard title="En yoğun arayüz yönleri" items={data.topInterfaces} keyLabel="Kaynak → hedef arayüz" /> },
        { key: 'proto', node: <TopCard title="Protokol bazlı trafik" items={data.topProtocols} keyLabel="Protokol" /> },
      ]} />
    </>
  );
}

function TopCard({ title, items, keyLabel, extra }: { title: string; items: TrafficTop[]; keyLabel: string; extra?: string }) {
  const max = Math.max(1, ...items.map((i) => i.total));
  return (
    <Card title={title}>
      {items.length === 0 ? <Empty text="Veri yok." /> : (
        <table className="top">
          <thead><tr><th>{keyLabel}</th>{extra && <th>{extra}</th>}<th className="right">Trafik</th><th className="right">Oturum</th></tr></thead>
          <tbody>{items.map((i) => (
            <tr key={i.key}>
              <td className="mono" title={i.key}>{i.key}</td>
              {extra && <td>{i.extra ?? '—'}</td>}
              <td className="right"><div className="bar" style={{ width: `${(i.total / max) * 100}%` }} /><span title={`↓ ${bytes(i.received)}  ↑ ${bytes(i.sent)}`}>{bytes(i.total)}</span></td>
              <td className="right">{num(i.sessions)}</td>
            </tr>
          ))}</tbody>
        </table>
      )}
    </Card>
  );
}
