import { useMemo, useState } from 'react';
import { qs } from '../api';
import { useApi } from '../hooks';
import { Card, Chart, Empty, ErrorBox, Loading } from '../components/all';
import { bytes, num } from '../format';
import { useDeviceSelection } from '../deviceSelection';
import { Hours, timeLabel } from './monitoring/common';
import { Board } from '../components/Board';

interface Cat { category: string; sent: number; rcvd: number; sessions: number; users: number; services: number }
interface Svc { service: string; category: string; sent: number; rcvd: number; sessions: number; users: number }
interface Usr { who: string; category: string; services: string; sent: number; rcvd: number; sessions: number }
interface Resp { labels: Record<string, string>; categories: Cat[]; services: Svc[]; users: Usr[]; timeline: { ts: number; category: string; bytes: number }[] }

const COLORS: Record<string, string> = { ai: '#a855f7', storage: '#0ea5e9', remote: '#f97316', proxy: '#ef4444', mail: '#22c55e', social: '#eab308' };
const ICON: Record<string, string> = { ai: '🤖', storage: '📦', remote: '🖥', proxy: '🕶', mail: '✉', social: '💬' };

export function ShadowIt({ nav }: { nav: (p: string, params?: Record<string, string>) => void }) {
  const [hours, setHours] = useState(24);
  const [cat, setCat] = useState('');
  const sel = useDeviceSelection();
  const { data, error } = useApi<Resp>(`/api/shadow${qs({ hours, device: sel.logDevices, category: cat })}`, 60_000);

  const chart = useMemo(() => {
    if (!data) return null;
    const ts = Array.from(new Set(data.timeline.map((t) => t.ts))).sort((a, b) => a - b);
    const cats = Array.from(new Set(data.timeline.map((t) => t.category)));
    return {
      tooltip: { trigger: 'axis', valueFormatter: (v: number) => bytes(v) }, legend: { top: 0 },
      grid: { left: 70, right: 10, top: 34, bottom: 26 },
      xAxis: { type: 'category', data: ts.map((t) => timeLabel(t, hours)) },
      yAxis: { type: 'value', axisLabel: { formatter: (v: number) => bytes(v) } },
      series: cats.map((c) => ({ name: data.labels[c] ?? c, type: 'bar', stack: 's', itemStyle: { color: COLORS[c] },
        data: ts.map((t) => data.timeline.find((x) => x.ts === t && x.category === c)?.bytes ?? 0) })),
    };
  }, [data, hours]);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const L = (c: string) => data.labels[c] ?? c;

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Shadow IT ve Yapay Zekâ</h2>
          <p className="muted">BT onayı dışında kullanılan bulut servisleri: yapay zekâ sohbetleri, dosya paylaşımı, uzaktan erişim, VPN/proxy. "Yüklenen" sütunu şirket verisinin dışarı çıktığını gösterir.</p>
        </div>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>{sel.picker}<Hours hours={hours} set={setHours} /></div>
      </div>
      <div className="shadow-cats">
        <div className={`shadow-cat${cat === '' ? ' on' : ''}`} onClick={() => setCat('')}><div className="sc-name">Tümü</div><div className="sc-val">{bytes(data.categories.reduce((a, c) => a + c.sent + c.rcvd, 0))}</div></div>
        {Object.keys(data.labels).map((k) => {
          const c = data.categories.find((x) => x.category === k);
          return (
            <div key={k} className={`shadow-cat${cat === k ? ' on' : ''}`} style={{ borderTopColor: COLORS[k] }} onClick={() => setCat(cat === k ? '' : k)}>
              <div className="sc-name">{ICON[k]} {L(k)}</div>
              <div className="sc-val">{c ? `↑ ${bytes(c.sent)}` : '—'}</div>
              <div className="muted small">{c ? `${num(c.users)} kişi · ${num(c.services)} servis` : 'kullanım yok'}</div>
            </div>
          );
        })}
      </div>
      {data.categories.length === 0 ? <Card><Empty text="Bu aralıkta tanınan servis kullanımı yok. (Tanıma için FortiGate'te SSL sertifika denetimi veya web filtre / uygulama kontrolü logları açık olmalı.)" /></Card> : (
        <>
          <Card title="Zaman içinde kullanım">{chart && <Chart option={chart} height={240} />}</Card>
          <Board id="shadow" items={[
            { key: 'services', size: 3, node: (
              <Card title="Servisler">
                <table className="top"><thead><tr><th>Servis</th><th>Kategori</th><th className="right">Kişi</th><th className="right">Yüklenen</th><th className="right">İndirilen</th><th className="right">Oturum</th></tr></thead>
                  <tbody>{data.services.map((s) => (
                    <tr key={s.service + s.category} className="clickable" onClick={() => nav('explorer', { field: 'svc', value: s.service })}>
                      <td><b>{s.service}</b></td><td><span className="cat-dot" style={{ background: COLORS[s.category] }} /> {L(s.category)}</td>
                      <td className="right">{num(s.users)}</td><td className="right"><b>{bytes(s.sent)}</b></td><td className="right">{bytes(s.rcvd)}</td><td className="right">{num(s.sessions)}</td>
                    </tr>))}</tbody></table>
              </Card>) },
            { key: 'users', size: 3, node: (
              <Card title="Kim, hangi servisi kullanıyor?">
                <table className="top"><thead><tr><th>Kullanıcı / bilgisayar</th><th>Kategori</th><th>Servisler</th><th className="right">Yüklenen</th><th className="right">İndirilen</th><th className="right">Oturum</th></tr></thead>
                  <tbody>{data.users.map((u) => (
                    <tr key={u.who + u.category} className="clickable" onClick={() => nav('explorer', { field: 'who', value: u.who })}>
                      <td><b>{u.who}</b></td><td><span className="cat-dot" style={{ background: COLORS[u.category] }} /> {L(u.category)}</td>
                      <td className="small">{u.services.split(',').join(', ')}</td>
                      <td className="right"><b>{bytes(u.sent)}</b></td><td className="right">{bytes(u.rcvd)}</td><td className="right">{num(u.sessions)}</td>
                    </tr>))}</tbody></table>
              </Card>) },
          ]} />
        </>
      )}
      <p className="muted small">Büyük yüklemeler "Yapay zekâ / dosya paylaşım servisine büyük yükleme" uyarısını üretir (eşik: Alarmlar → Kurallar).</p>
    </>
  );
}
