import { useMemo, useState } from 'react';
import { api, qs } from '../api';
import { useApi } from '../hooks';
import { Card, Chart, Empty, ErrorBox, Loading } from '../components/all';
import { ago, bytes, dt, num } from '../format';
import { useDeviceSelection } from '../deviceSelection';
import type { AlertRow } from './Alerts';

interface Asset {
  id: number; key: string; mac?: string | null; ip?: string | null; hostname?: string | null; os?: string | null; devType?: string | null;
  vendor?: string | null; who?: string | null; device?: string | null; intf?: string | null; firstSeen: string; lastSeen: string; note?: string | null;
}

export function Assets({ nav }: { nav: (p: string, params?: Record<string, string>) => void }) {
  const [q, setQ] = useState('');
  const [search, setSearch] = useState('');
  const [onlyNew, setOnlyNew] = useState(false);
  const [sel, setSel] = useState<number | null>(null);
  const devs = useDeviceSelection();
  const devFilter = devs.filtered ? devs.selected.map((d) => d.hostname || d.name).join(',') : undefined;
  const { data, error } = useApi<{ total: number; new7: number; active24: number; learningUntil?: string; rows: Asset[] }>(
    `/api/assets${qs({ q: search, newDays: onlyNew ? 7 : undefined, device: devFilter })}`, 60_000);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const learning = data.learningUntil && new Date(data.learningUntil).getTime() > Date.now();

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Varlık Envanteri</h2>
          <p className="muted">Ağda trafik oluşturan cihazlar: FortiGate'in cihaz tanıma bilgisinden (MAC, bilgisayar adı, işletim sistemi, üretici). Daha önce görülmemiş bir cihaz uyarı üretir.</p>
        </div>
        {devs.picker}
      </div>
      {learning && <div className="warn-box">Öğrenme süresi: {dt(data.learningUntil!)} tarihine kadar yeni cihaz uyarısı üretilmez (mevcut cihazlar envantere ekleniyor).</div>}
      <div className="stats">
        <div className="stat info"><span className="stat-value">{num(data.total)}</span><span className="stat-label">Toplam cihaz</span></div>
        <div className="stat ok"><span className="stat-value">{num(data.active24)}</span><span className="stat-label">Son 24 saatte aktif</span></div>
        <div className={`stat ${data.new7 > 0 ? 'warn' : ''}`} onClick={() => setOnlyNew(!onlyNew)} style={{ cursor: 'pointer' }}><span className="stat-value">{num(data.new7)}</span><span className="stat-label">Son 7 günde yeni {onlyNew ? '(filtre açık)' : ''}</span></div>
      </div>
      <div className={sel ? 'split' : ''}>
        <Card title="Cihazlar" actions={
          <form onSubmit={(e) => { e.preventDefault(); setSearch(q); }} style={{ display: 'flex', gap: 6 }}>
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="IP, MAC, ad, işletim sistemi, kullanıcı…" style={{ width: 280 }} />
            <button className="btn ghost" type="submit">Ara</button>
          </form>
        }>
          {data.rows.length === 0 ? <Empty text="Cihaz yok. Envanter, FortiGate trafik loglarındaki kaynak MAC adresinden oluşur. FortiGate'te iç arayüzde 'Device detection' açık olmalı (Network → Interfaces → internal → Device detection)." /> : (
            <div className="table-wrap">
              <table className="logs">
                <thead><tr><th>Ad</th><th>IP</th><th>MAC</th><th>İşletim sistemi / tür</th><th>Üretici</th><th>Kullanıcı</th><th>FortiGate / arayüz</th><th>İlk görülme</th><th>Son görülme</th></tr></thead>
                <tbody>
                  {data.rows.map((a) => {
                    const isNew = Date.now() - new Date(a.firstSeen).getTime() < 7 * 86400_000;
                    return (
                      <tr key={a.id} className={`clickable${sel === a.id ? ' sel' : ''}`} onClick={() => setSel(a.id)}>
                        <td><b>{a.hostname ?? '—'}</b>{isNew && <span className="chip new-chip">yeni</span>}{a.note && <div className="muted small">{a.note}</div>}</td>
                        <td className="mono">{a.ip ?? '—'}</td>
                        <td className="mono small">{a.mac ?? '—'}</td>
                        <td>{a.os ?? '—'}{a.devType && <div className="muted small">{a.devType}</div>}</td>
                        <td>{a.vendor ?? '—'}</td>
                        <td>{a.who ?? '—'}</td>
                        <td className="small">{a.device ?? '—'}{a.intf && <div className="muted">{a.intf}</div>}</td>
                        <td className="small">{dt(a.firstSeen)}</td>
                        <td className="small">{ago(a.lastSeen)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>
        {sel && <AssetDetail key={sel} id={sel} onClose={() => setSel(null)} nav={nav} />}
      </div>
    </>
  );
}

function AssetDetail({ id, onClose, nav }: { id: number; onClose: () => void; nav: (p: string, params?: Record<string, string>) => void }) {
  const { data, error, reload } = useApi<{ asset: Asset; hourly: { ts: number; sent: number; rcvd: number; sessions: number }[]; alerts: AlertRow[] }>(`/api/assets/${id}?days=7`);
  const [note, setNote] = useState<string | null>(null);
  const chart = useMemo(() => data && {
    tooltip: { trigger: 'axis', valueFormatter: (v: number) => bytes(v) }, legend: { top: 0 },
    grid: { left: 64, right: 10, top: 30, bottom: 26 },
    xAxis: { type: 'category', data: data.hourly.map((h) => new Date(h.ts).toLocaleString('tr-TR', { day: '2-digit', month: '2-digit', hour: '2-digit' })) },
    yAxis: { type: 'value', axisLabel: { formatter: (v: number) => bytes(v) } },
    series: [
      { name: 'Yüklenen', type: 'bar', stack: 't', data: data.hourly.map((h) => h.sent), itemStyle: { color: '#f97316' } },
      { name: 'İndirilen', type: 'bar', stack: 't', data: data.hourly.map((h) => h.rcvd), itemStyle: { color: '#22d3ee' } },
    ],
  }, [data]);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Card><Loading /></Card>;
  const a = data.asset;
  return (
    <Card title={a.hostname ?? a.ip ?? a.mac ?? 'Cihaz'} actions={<a className="muted" onClick={onClose}>Kapat ✕</a>}>
      <table className="kv"><tbody>
        <tr><th>IP</th><td className="mono">{a.ip ? <a onClick={() => nav('ip', { ip: a.ip! })}>{a.ip}</a> : '—'}</td></tr>
        <tr><th>MAC</th><td className="mono">{a.mac ?? '—'}</td></tr>
        <tr><th>İşletim sistemi</th><td>{a.os ?? '—'} {a.devType ? `(${a.devType})` : ''}</td></tr>
        <tr><th>Üretici</th><td>{a.vendor ?? '—'}</td></tr>
        <tr><th>Son kullanıcı</th><td>{a.who ?? '—'}</td></tr>
        <tr><th>İlk / son görülme</th><td>{dt(a.firstSeen)} / {dt(a.lastSeen)}</td></tr>
      </tbody></table>
      <div className="form" style={{ marginTop: 10 }}>
        <label>Not (ör. "Muhasebe yazıcısı")
          <div style={{ display: 'flex', gap: 6 }}>
            <input value={note ?? a.note ?? ''} onChange={(e) => setNote(e.target.value)} />
            <button className="btn ghost" type="button" onClick={async () => { await api.put(`/api/assets/${id}/note`, { note: note ?? a.note ?? '' }); reload(); }}>Kaydet</button>
          </div>
        </label>
      </div>
      <h4 className="sub" style={{ marginTop: 14 }}>Son 7 gün saatlik trafik</h4>
      {data.hourly.length === 0 ? <p className="muted small">Saatlik özet henüz yok (her saat başı hesaplanır).</p> : chart && <Chart option={chart} height={200} />}
      <h4 className="sub" style={{ marginTop: 14 }}>İlgili uyarılar (30 gün)</h4>
      {data.alerts.length === 0 ? <p className="muted small">Uyarı yok.</p> : (
        <table className="logs compact"><tbody>{data.alerts.map((r) => (
          <tr key={r.id}><td className="small">{dt(r.ts)}</td><td><span className={`pill lvl-${r.level}`}>{r.ruleName}</span></td><td className="wrap small">{r.message}</td></tr>
        ))}</tbody></table>
      )}
    </Card>
  );
}
