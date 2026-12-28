import { useState } from 'react';
import { useApi } from '../hooks';
import { Card, ErrorBox, Loading } from '../components/all';
import { dt, num } from '../format';

interface Tech { id: string; name: string; nameTr: string; count: number; last?: string | null }
interface Tactic { id: string; name: string; nameTr: string; techniques: Tech[] }

export function MitreMatrix({ nav }: { nav: (p: string, params?: Record<string, string>) => void }) {
  const [days, setDays] = useState(30);
  const { data, error } = useApi<{ days: number; total: number; tactics: Tactic[] }>(`/api/mitre?days=${days}`, 60_000);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const max = Math.max(1, ...data.tactics.flatMap((t) => t.techniques.map((x) => x.count)));
  return (
    <>
      <div className="page-head">
        <div>
          <h2>MITRE ATT&amp;CK</h2>
          <p className="muted">Uyarıların saldırı yaşam döngüsündeki yeri. Renk yoğunluğu uyarı sayısını gösterir; bir tekniğe tıklayınca o uyarılar listelenir.</p>
        </div>
        <div className="seg">
          {[7, 30, 90, 365].map((d) => <button key={d} type="button" className={days === d ? 'on' : ''} onClick={() => setDays(d)}>{d} gün</button>)}
        </div>
      </div>
      <Card title={<>Matris <span className="muted small">— {num(data.total)} eşlenmiş uyarı, son {data.days} gün</span></>}>
        <div className="mitre-grid">
          {data.tactics.map((t) => (
            <div key={t.id} className="mitre-col">
              <div className="mitre-tactic" title={`${t.id} ${t.name}`}>{t.nameTr}<span>{t.name}</span></div>
              {t.techniques.map((x) => {
                const heat = x.count === 0 ? 0 : 0.2 + 0.8 * (x.count / max);
                return (
                  <div key={x.id} className={`mitre-tech${x.count ? ' hit' : ''}`} style={x.count ? { background: `rgba(244, 63, 94, ${heat.toFixed(2)})` } : undefined}
                    onClick={() => x.count && nav('alerts', { mitre: x.id, days: String(days) })}
                    title={`${x.id} ${x.name}${x.last ? `\nSon: ${dt(x.last)}` : ''}`}>
                    <div className="mt-id">{x.id}</div>
                    <div className="mt-name">{x.nameTr}</div>
                    {x.count > 0 && <div className="mt-count">{num(x.count)}</div>}
                  </div>
                );
              })}
            </div>
          ))}
        </div>
        <p className="muted small">Yalnızca Xenon'un FortiGate loglarından tespit edebildiği teknikler gösterilir. Eşleme: kaba kuvvet T1110, istismar T1190, zararlı sunucu iletişimi T1071, veri sızdırma T1048/T1567, yeni cihaz T1200 vb.</p>
      </Card>
    </>
  );
}
