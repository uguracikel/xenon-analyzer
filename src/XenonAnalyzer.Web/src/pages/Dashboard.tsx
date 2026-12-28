import { useMemo, useState } from 'react';
import type { Dashboard as D } from '../api';
import { useApi } from '../hooks';
import { Card, Chart, ErrorBox, Loading, RangePicker, Stat, TopList } from '../components/all';
import type { Nav } from '../App';
import { useDeviceSelection } from '../deviceSelection';
import { qs } from '../api';

export function Dashboard({ nav }: { nav: Nav }) {
  const [hours, setHours] = useState(24);
  const sel = useDeviceSelection();
  const { data, error } = useApi<D>(`/api/dashboard${qs({ hours, device: sel.logDevices })}`, 30_000);

  const timeline = useMemo(() => {
    if (!data) return null;
    const fmt = (ts: number) => {
      const d = new Date(ts);
      return hours > 48 ? d.toLocaleDateString('tr-TR', { day: '2-digit', month: '2-digit' }) + ' ' + d.toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' }) : d.toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' });
    };
    return {
      tooltip: { trigger: 'axis' },
      legend: { data: ['Tüm loglar', 'Saldırı ve başarısız giriş'], top: 0 },
      grid: { left: 50, right: 50, top: 36, bottom: 30 },
      xAxis: { type: 'category', data: data.timeline.map((b) => fmt(b.ts)) },
      yAxis: [{ type: 'value', name: 'Log' }, { type: 'value', name: 'Saldırı', splitLine: { show: false } }],
      series: [
        { name: 'Tüm loglar', type: 'line', smooth: true, showSymbol: false, areaStyle: { opacity: 0.15 }, data: data.timeline.map((b) => b.count), itemStyle: { color: '#22d3ee' } },
        { name: 'Saldırı ve başarısız giriş', type: 'bar', yAxisIndex: 1, data: data.attackTimeline.map((b) => b.count), itemStyle: { color: '#f43f5e' } },
      ],
    };
  }, [data, hours]);

  const countries = useMemo(() => data && {
    tooltip: { trigger: 'item' },
    series: [{
      type: 'pie', radius: ['45%', '75%'], itemStyle: { borderRadius: 4, borderColor: 'transparent', borderWidth: 2 },
      label: { formatter: '{b}\n{d}%' },
      data: data.topCountries.slice(0, 8).map((c) => ({ name: c.key, value: c.count })),
    }],
  }, [data]);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;

  return (
    <>
      <div className="page-head">
        <h2>Güvenlik Özeti</h2>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>{sel.picker}<RangePicker hours={hours} onChange={setHours} /></div>
      </div>

      <div className="stats">
        <Stat label="Toplam log" value={data.totalLogs} tone="info" onClick={() => nav('explorer', { hours })} />
        <Stat label="IPS saldırısı" value={data.ipsAttacks} tone="danger" onClick={() => nav('attacks', { hours })} />
        <Stat label="Başarısız admin girişi" value={data.adminLoginFailed} tone="danger" onClick={() => nav('logins', { hours })} />
        <Stat label="Başarısız VPN girişi" value={data.vpnLoginFailed} tone="warn" onClick={() => nav('logins', { hours })} />
        <Stat label="Engellenen bağlantı" value={data.localDenied} tone="warn" onClick={() => nav('scans', { hours })} />
        <Stat label="Virüs" value={data.viruses} tone="danger" onClick={() => nav('explorer', { hours, kind: 'VirusDetected' })} />
        <Stat label="Engellenen site" value={data.webBlocked} onClick={() => nav('explorer', { hours, kind: 'WebBlocked' })} />
        <Stat label="Yapılandırma değişikliği" value={data.configChanged} onClick={() => nav('explorer', { hours, kind: 'ConfigChanged' })} />
      </div>

      <Card title="Zaman çizelgesi">{timeline && <Chart option={timeline} height={280} />}</Card>

      <div className="grid2">
        <Card title="En çok saldıran IP'ler">
          <TopList items={data.topAttackers} keyLabel="IP" extraLabel="Ülke" onSelect={(ip) => nav('ip', { ip, hours })} />
        </Card>
        <Card title="Saldırıların geldiği ülkeler">
          {data.topCountries.length > 0 && countries ? <Chart option={countries} height={300} onClick={(c) => nav('explorer', { hours, country: c })} /> : <TopList items={[]} keyLabel="" />}
        </Card>
        <Card title="En sık IPS imzaları">
          <TopList items={data.topAttacks} keyLabel="Saldırı" extraLabel="Şiddet" onSelect={(q) => nav('attacks', { hours, q })} />
        </Card>
        <Card title="En çok taranan portlar">
          <TopList items={data.topScannedPorts} keyLabel="Port" extraLabel="Servis" onSelect={(p) => nav('scans', { hours, dstPort: p })} />
        </Card>
      </div>
    </>
  );
}
