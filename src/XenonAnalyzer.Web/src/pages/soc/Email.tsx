import { useMemo, useState } from 'react';
import { qs } from '../../api';
import { useApi } from '../../hooks';
import { Card, Chart, ErrorBox, Loading, TopList } from '../../components/all';
import { num } from '../../format';
import { useDeviceSelection } from '../../deviceSelection';
import { Hours, timeLabel } from '../monitoring/common';
import { Kpi } from '../noc/Sla';

interface Facet { key: string; count: number }
interface Resp { total: number; spam: number; blocked: number; viruses: number; mailTraffic: number; senders: Facet[]; recipients: Facet[]; actions: Facet[]; timeline: { ts: number; spam: number; other: number }[]; virusNames: Facet[] }
const ACT: Record<string, string> = { blocked: 'Engellendi', tagged: 'Etiketlendi (spam)', 'log-only': 'Yalnızca kaydedildi', discard: 'Atıldı', reject: 'Reddedildi', pass: 'Geçti' };

export function EmailSecurity({ nav }: { nav: (p: string, params?: Record<string, string>) => void }) {
  const [hours, setHours] = useState(24);
  const sel = useDeviceSelection();
  const { data, error } = useApi<Resp>(`/api/email${qs({ hours, device: sel.logDevices })}`, 60_000);
  const chart = useMemo(() => data && ({
    tooltip: { trigger: 'axis' }, legend: { top: 0 }, grid: { left: 40, right: 10, top: 30, bottom: 26 },
    xAxis: { type: 'category', data: data.timeline.map((t) => timeLabel(t.ts, hours)) }, yAxis: { type: 'value', minInterval: 1 },
    series: [{ name: 'Spam / engellenen', type: 'bar', stack: 'm', data: data.timeline.map((t) => t.spam), itemStyle: { color: '#f59e0b' } },
      { name: 'Diğer e-postalar', type: 'bar', stack: 'm', data: data.timeline.map((t) => t.other), itemStyle: { color: '#3b82f6' } }],
  }), [data, hours]);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const none = data.total === 0 && data.viruses === 0;
  return (
    <>
      <div className="page-head">
        <div>
          <h2>E-posta Güvenliği</h2>
          <p className="muted">FortiGate e-posta filtresi (antispam) ve e-posta trafiğinde (SMTP/POP3/IMAP) yakalanan virüsler: spam oranı, en çok gönderen/alan adresler.</p>
        </div>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>{sel.picker}<Hours hours={hours} set={setHours} /></div>
      </div>
      {none && (
        <div className="warn-box" style={{ marginBottom: 12 }}>
          Bu aralıkta e-posta filtresi logu yok. Bu ekranın dolması için FortiGate'te e-posta sunucusuna giden/gelen SMTP trafiğinin geçtiği güvenlik kuralına
          bir <b>e-posta filtre profili</b> (Security Profiles → Email Filter) ve antivirüs profili uygulanmalı, e-posta logları syslog'a gönderilmelidir.
          E-posta bulutta (Microsoft 365, Google) ise trafik şifreli geçtiği için FortiGate yalnızca bağlantıyı görür; bu durumda değerler boş kalır.
        </div>
      )}
      <div className="kpis">
        <Kpi label="Filtrelenen e-posta" value={num(data.total)} />
        <Kpi label="Spam / şüpheli" value={`${num(data.spam)}${data.total ? ` (%${Math.round((data.spam * 100) / data.total)})` : ''}`} tone={data.spam ? 'warn' : undefined} />
        <Kpi label="Engellenen" value={num(data.blocked)} />
        <Kpi label="E-postada virüs" value={num(data.viruses)} tone={data.viruses ? 'danger' : 'ok'} onClick={() => nav('security')} />
      </div>
      <Card title="Zaman içinde">{chart && <Chart option={chart} height={220} />}</Card>
      <div className="row3">
        <Card title="En çok gönderen adresler"><TopList items={data.senders} keyLabel="Gönderen" /></Card>
        <Card title="En çok e-posta alanlar"><TopList items={data.recipients} keyLabel="Alıcı" /></Card>
        <Card title="Aksiyonlar"><TopList items={data.actions.map((a) => ({ ...a, key: ACT[a.key] ?? a.key }))} keyLabel="Aksiyon" /></Card>
      </div>
      {data.virusNames.length > 0 && <Card title="E-postada yakalanan virüsler"><TopList items={data.virusNames} keyLabel="Virüs" /></Card>}
    </>
  );
}
