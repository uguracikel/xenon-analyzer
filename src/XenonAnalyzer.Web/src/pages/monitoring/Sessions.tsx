import { useDeviceSelection } from '../../deviceSelection';
import { useMemo, useState } from 'react';
import { Card, Chart, Loading } from '../../components/all';
import { useApi } from '../../hooks';
import { num } from '../../format';
import { Hours, NoDevice, lineOption, type Series, DeviceSections, logDevicesOf, type Overview } from './common';
import type { TrafficSummary } from '../Traffic';

export function Sessions() {
  const sel = useDeviceSelection();
  const [hours, setHours] = useState(24);
  if (!sel.devices) return <Loading />;
  if (sel.devices.length === 0) return <Card><NoDevice /></Card>;
  return (
    <>
      <div className="page-head">
        <div><h2>Firewall Sessions</h2><p className="muted">Oturum sayısı ve yeni bağlantı hızı (REST API); protokol ve arayüz dağılımı (syslog).</p></div>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>{sel.picker}<Hours hours={hours} set={setHours} /></div>
      </div>
      <DeviceSections selected={sel.selected} render={(d) => <SessionsBody key={d.id} id={d.id} dev={d} hours={hours} />} />
    </>
  );
}

function SessionsBody({ id, dev, hours }: { id: number; dev: Overview; hours: number }) {
  void dev;
  const series = useApi<Series>(id ? `/api/monitoring/${id}/metrics?keys=sessions,setuprate&hours=${hours}&points=300` : null, 60_000);
  const traffic = useApi<TrafficSummary>(`/api/traffic?hours=1&device=${encodeURIComponent(logDevicesOf(dev))}`, 60_000);
  const opt = useMemo(() => series.data && lineOption(series.data, { sessions: 'Aktif oturum', setuprate: 'Yeni oturum/sn' }, hours), [series.data, hours]);

  const protoOpt = useMemo(() => traffic.data && {
    tooltip: { trigger: 'item' },
    series: [{ type: 'pie', radius: ['45%', '75%'], label: { formatter: '{b}\n{d}%' }, data: traffic.data.topProtocols.map((p) => ({ name: p.key, value: p.sessions })) }],
  }, [traffic.data]);


  return (
    <>
      <div className="stats">
        <div className="stat info"><span className="stat-value">{num(dev?.sessions)}</span><span className="stat-label">Aktif oturum</span></div>
        <div className="stat"><span className="stat-value">{num(dev?.setupRate)}</span><span className="stat-label">Yeni bağlantı / sn</span></div>
        <div className="stat"><span className="stat-value">yok</span><span className="stat-label">Maksimum oturum kapasitesi (FortiGate API'de yok)</span></div>
        <div className="stat"><span className="stat-value">yok</span><span className="stat-label">Kullanım yüzdesi (kapasite bilinmiyor)</span></div>
      </div>
      <Card title="Oturum geçmişi">{opt ? <Chart option={opt} height={280} /> : <Loading />}</Card>
      <div className="grid2">
        <Card title="Protokol dağılımı (son 1 saat, kapanan oturumlar — syslog)">
          {traffic.data && traffic.data.sessions > 0 && protoOpt ? <Chart option={protoOpt} height={260} /> : <div className="empty">Son 1 saatte trafik logu yok.</div>}
        </Card>
        <Card title="Arayüz bazlı oturum dağılımı (son 1 saat — syslog)">
          {traffic.data && traffic.data.topInterfaces.length > 0 ? (
            <table className="top"><thead><tr><th>Arayüz</th><th className="right">Oturum</th></tr></thead>
              <tbody>{[...traffic.data.topInterfaces].sort((a, b) => b.sessions - a.sessions).map((i) => <tr key={i.key}><td>{i.key}</td><td className="right">{num(i.sessions)}</td></tr>)}</tbody></table>
          ) : <div className="empty">Veri yok.</div>}
        </Card>
      </div>
      <p className="muted small">FortiGate REST API maksimum oturum kapasitesini ve TCP/UDP anlık dağılımını vermez; bu değerler uydurulmaz. Oturum sayısı uyarısı için eşiği cihaz modelinizin kapasitesine göre Alarmlar → Kurallar'dan girin.</p>
    </>
  );
}
