import { useDeviceSelection } from '../../deviceSelection';
import { useMemo, useState } from 'react';
import { Card, Chart, Loading } from '../../components/all';
import { useApi } from '../../hooks';
import { num } from '../../format';
import { Hours, NoDevice, lineOption, type Series, DeviceSections, type Overview } from './common';

interface Period { label: string; current: Stat; previous: Stat }
interface Stat { avg?: number | null; min?: number | null; max?: number | null; samples: number }

export function CpuRam() {
  const sel = useDeviceSelection();
  const [hours, setHours] = useState(24);
  if (!sel.devices) return <Loading />;
  if (sel.devices.length === 0) return <Card><NoDevice /></Card>;
  return (
    <>
      <div className="page-head">
        <div><h2>CPU / RAM</h2><p className="muted">Sistem kaynakları ve oturum sayısı (dakikalık örnekler).</p></div>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>{sel.picker}<Hours hours={hours} set={setHours} /></div>
      </div>
      <DeviceSections selected={sel.selected} render={(d) => <CpuRamBody key={d.id} id={d.id} dev={d} hours={hours} />} />
    </>
  );
}

function CpuRamBody({ id, dev, hours }: { id: number; dev: Overview; hours: number }) {
  void dev;
  const q = id ? `&hours=${hours}&points=300` : '';
  const res = useApi<Series>(id ? `/api/monitoring/${id}/metrics?keys=cpu,mem,disk${q}` : null, 60_000);
  const ses = useApi<Series>(id ? `/api/monitoring/${id}/metrics?keys=sessions,setuprate${q}` : null, 60_000);
  const temp = useApi<Series>(id ? `/api/monitoring/${id}/metrics?keys=temp.max${q}` : null, 60_000);
  const cmpCpu = useApi<Period[]>(id ? `/api/monitoring/${id}/compare?key=cpu` : null, 300_000);
  const cmpMem = useApi<Period[]>(id ? `/api/monitoring/${id}/compare?key=mem` : null, 300_000);

  const resOpt = useMemo(() => res.data && { ...lineOption(res.data, { cpu: 'CPU %', mem: 'RAM %', disk: 'Disk %' }, hours, '%'), yAxis: { type: 'value', max: 100, name: '%' } }, [res.data, hours]);
  const sesOpt = useMemo(() => ses.data && lineOption(ses.data, { sessions: 'Aktif oturum', setuprate: 'Yeni oturum/sn' }, hours), [ses.data, hours]);
  const tempOpt = useMemo(() => temp.data && temp.data['temp.max']?.length ? lineOption(temp.data, { 'temp.max': 'En yüksek sıcaklık °C' }, hours, '°C') : null, [temp.data, hours]);


  return (
    <>
      <Card title="CPU, RAM ve disk kullanımı">{resOpt ? <Chart option={resOpt} height={300} /> : <Loading />}</Card>
      <div className="grid2">
        <Card title="Oturumlar">{sesOpt ? <Chart option={sesOpt} height={260} /> : <Loading />}</Card>
        <Card title="Sıcaklık">{tempOpt ? <Chart option={tempOpt} height={260} /> : <div className="empty">Bu cihaz sıcaklık verisi sağlamıyor.</div>}</Card>
      </div>
      <Card title="Dönem karşılaştırması (önceki dönemle)">
        <div className="table-wrap">
          <table className="logs">
            <thead><tr><th>Dönem</th><th>CPU ort. (şimdi / önce)</th><th>CPU en yüksek</th><th>RAM ort. (şimdi / önce)</th><th>RAM en yüksek</th></tr></thead>
            <tbody>
              {(cmpCpu.data ?? []).map((p, i) => {
                const m = cmpMem.data?.[i];
                return (
                  <tr key={p.label}>
                    <td>{p.label}</td>
                    <td>{f(p.current.avg)} / {f(p.previous.avg)} {trend(p.current.avg, p.previous.avg)}</td>
                    <td>{f(p.current.max)}</td>
                    <td>{f(m?.current.avg)} / {f(m?.previous.avg)} {trend(m?.current.avg, m?.previous.avg)}</td>
                    <td>{f(m?.current.max)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <p className="muted small">Önceki dönem için veri yoksa "—" gösterilir (izleme yeni başladıysa normaldir). Örnek sayısı: {num(cmpCpu.data?.[0]?.current.samples)}</p>
      </Card>
    </>
  );
}

const f = (v?: number | null) => (v == null ? '—' : `%${v.toFixed(1)}`);
function trend(a?: number | null, b?: number | null) {
  if (a == null || b == null) return null;
  const d = a - b;
  if (Math.abs(d) < 0.5) return <span className="muted small">(≈)</span>;
  return <span className={d > 0 ? 'warn-text small' : 'small'} style={d < 0 ? { color: 'var(--ok)' } : undefined}>({d > 0 ? '▲' : '▼'} {Math.abs(d).toFixed(1)})</span>;
}
