import { useEffect, useMemo, useState } from 'react';
import { api, qs } from '../api';
import { useApi } from '../hooks';
import { Card, Chart, Empty, ErrorBox, Loading } from '../components/all';
import { ago, dt, num } from '../format';
import { useDeviceSelection } from '../deviceSelection';
import { Hours, timeLabel } from './monitoring/common';

interface Feed { id: string; name: string; url: string; format: string; enabled: boolean; builtIn: boolean; description?: string }
interface Settings { feeds: Feed[]; custom: string[]; allow: string[]; updateHours: number }
interface FeedStatus { id: string; count: number; ok: boolean; error?: string | null; updated?: string | null }
interface Top { key: string; count: number; extra?: string | null }
interface Summary { hits: number; hosts: number; indicators: number; topIndicators: Top[]; topHosts: Top[]; topFeeds: Top[]; timeline: { ts: number; count: number }[] }

export function ThreatIntel({ isAdmin, nav }: { isAdmin: boolean; nav: (p: string, params?: Record<string, string>) => void }) {
  const [hours, setHours] = useState(24);
  const sel = useDeviceSelection();
  const sum = useApi<Summary>(`/api/intel/summary${qs({ hours, device: sel.logDevices })}`, 60_000);
  const cfg = useApi<{ settings: Settings; status: Record<string, FeedStatus>; indicators: number }>('/api/intel', 60_000);
  const [s, setS] = useState<Settings | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [check, setCheck] = useState('');
  const [checkRes, setCheckRes] = useState<string | null>(null);
  useEffect(() => { if (cfg.data) setS(cfg.data.settings); }, [cfg.data]);

  const chart = useMemo(() => sum.data && {
    tooltip: { trigger: 'axis' }, grid: { left: 40, right: 10, top: 10, bottom: 26 },
    xAxis: { type: 'category', data: sum.data.timeline.map((t) => timeLabel(t.ts, hours)) },
    yAxis: { type: 'value', minInterval: 1 },
    series: [{ type: 'bar', data: sum.data.timeline.map((t) => t.count), itemStyle: { color: '#f43f5e' } }],
  }, [sum.data, hours]);

  if (sum.error) return <ErrorBox error={sum.error} />;
  if (!sum.data || !cfg.data || !s) return <Loading />;
  const d = sum.data;

  const run = async (what: string, fn: () => Promise<string>) => {
    setBusy(what); setMsg(null);
    try { setMsg(await fn()); cfg.reload(); sum.reload(); }
    catch (e) { setMsg(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(null); }
  };

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Tehdit İstihbaratı</h2>
          <p className="muted">İç ağdan, ücretsiz tehdit listelerindeki (botnet komuta sunucuları, zararlı yazılım ve oltalama siteleri) adreslere giden bağlantılar. Listeler {s.updateHours} saatte bir güncellenir.</p>
        </div>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>{sel.picker}<Hours hours={hours} set={setHours} /></div>
      </div>
      <div className="stats">
        <div className={`stat ${d.hits > 0 ? 'danger' : 'ok'}`}><span className="stat-value">{num(d.hits)}</span><span className="stat-label">Eşleşen bağlantı</span></div>
        <div className={`stat ${d.hosts > 0 ? 'danger' : 'ok'}`}><span className="stat-value">{num(d.hosts)}</span><span className="stat-label">Etkilenen iç cihaz</span></div>
        <div className="stat"><span className="stat-value">{num(d.indicators)}</span><span className="stat-label">Farklı zararlı adres</span></div>
        <div className="stat info"><span className="stat-value">{num(cfg.data.indicators)}</span><span className="stat-label">Yüklü gösterge</span></div>
      </div>
      {d.hits === 0 ? (
        <Card><Empty text={cfg.data.indicators === 0 ? 'Listeler henüz yüklenmedi. Sunucunun internete erişimini kontrol edin ve "Şimdi güncelle"ye basın.' : 'Bu aralıkta tehdit listelerindeki bir adresle iletişim görülmedi.'} /></Card>
      ) : (
        <>
          <Card title="Zaman çizelgesi">{chart && <Chart option={chart} height={180} />}</Card>
          <div className="grid3">
            <Card title="Zararlı adresler">
              <table className="top"><thead><tr><th>Liste: adres</th><th>Cihaz</th><th className="right">Bağlantı</th></tr></thead>
                <tbody>{d.topIndicators.map((t) => <tr key={t.key} className="clickable" onClick={() => nav('explorer', { field: 'ioc', value: t.key })}><td className="mono">{t.key}</td><td>{t.extra}</td><td className="right">{num(t.count)}</td></tr>)}</tbody></table>
            </Card>
            <Card title="İletişim kuran iç cihazlar">
              <table className="top"><thead><tr><th>IP</th><th>Kullanıcı / PC</th><th className="right">Bağlantı</th></tr></thead>
                <tbody>{d.topHosts.map((t) => <tr key={t.key} className="clickable" onClick={() => nav('ip', { ip: t.key })}><td className="mono">{t.key}</td><td>{t.extra ?? '—'}</td><td className="right">{num(t.count)}</td></tr>)}</tbody></table>
            </Card>
            <Card title="Listeler">
              <table className="top"><thead><tr><th>Liste</th><th className="right">Bağlantı</th></tr></thead>
                <tbody>{d.topFeeds.map((t) => <tr key={t.key}><td>{t.key}</td><td className="right">{num(t.count)}</td></tr>)}</tbody></table>
            </Card>
          </div>
        </>
      )}

      <div className="grid2">
        <Card title="Tehdit listeleri" actions={isAdmin && <div style={{ display: 'flex', gap: 8 }}>
          <button className="btn ghost" disabled={busy !== null} type="button" onClick={() => run('update', async () => { const r = await api.post<{ indicators: number }>('/api/intel/update'); return `Güncellendi: ${num(r.indicators)} gösterge.`; })}>{busy === 'update' ? 'Güncelleniyor…' : 'Şimdi güncelle'}</button>
          <button className="btn ghost" disabled={busy !== null} type="button" onClick={() => run('retro', async () => { const r = await api.post<{ indicators: number; logs: number }>('/api/intel/retro?days=7'); return `Son 7 gün tarandı: ${num(r.indicators)} zararlı adres, ${num(r.logs)} log işaretlendi.`; })}>{busy === 'retro' ? 'Taranıyor…' : 'Son 7 günü tara'}</button>
        </div>}>
          <table className="logs">
            <thead><tr><th>Aktif</th><th>Liste</th><th>Gösterge</th><th>Son güncelleme</th></tr></thead>
            <tbody>
              {s.feeds.map((f, i) => {
                const st = cfg.data!.status[f.id];
                return (
                  <tr key={f.id}>
                    <td><input type="checkbox" checked={f.enabled} disabled={!isAdmin} onChange={(e) => setS({ ...s, feeds: s.feeds.map((x, n) => (n === i ? { ...x, enabled: e.target.checked } : x)) })} /></td>
                    <td className="wrap"><b>{f.name}</b><div className="muted small">{f.description}</div></td>
                    <td>{st ? num(st.count) : '—'}</td>
                    <td className="small">{st?.updated ? ago(st.updated) : '—'}{st && !st.ok && f.enabled && <div className="danger-text">{st.error}</div>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {msg && <p className="muted">{msg}</p>}
        </Card>
        <Card title="Özel liste ve istisnalar">
          <div className="form">
            <label>Kendi zararlı adreslerim (IP, ağ bloğu veya alan adı; satır başına bir tane)
              <textarea rows={5} value={s.custom.join('\n')} disabled={!isAdmin} onChange={(e) => setS({ ...s, custom: e.target.value.split('\n') })} placeholder={'185.220.101.0/24\nkotu-site.example'} />
            </label>
            <label>Asla eşleşmesin (yanlış alarm veren adresler)
              <textarea rows={3} value={s.allow.join('\n')} disabled={!isAdmin} onChange={(e) => setS({ ...s, allow: e.target.value.split('\n') })} placeholder="ornek-guvenilir.com" />
            </label>
            {isAdmin && <button className="btn primary" disabled={busy !== null} type="button" onClick={() => run('save', async () => { await api.put('/api/intel', s); return 'Kaydedildi.'; })}>Kaydet</button>}
            <div className="row2" style={{ marginTop: 8 }}>
              <label>Bir adresi listelerde ara<input value={check} onChange={(e) => setCheck(e.target.value)} placeholder="IP veya alan adı" /></label>
              <button className="btn ghost" style={{ alignSelf: 'end' }} type="button" onClick={async () => { const r = await api.get<{ feed?: string }>(`/api/intel/check?value=${encodeURIComponent(check.trim())}`); setCheckRes(r.feed ? `ZARARLI — ${r.feed}` : 'Listelerde yok.'); }}>Ara</button>
            </div>
            {checkRes && <div className={checkRes.startsWith('ZARARLI') ? 'error' : 'muted'}>{checkRes}</div>}
          </div>
        </Card>
      </div>
      <p className="muted small">Son kontrol: {dt(Date.now())}. Listeler sunucuya indirilir; eşleştirme tamamen yerelde yapılır, loglarınız dışarı gönderilmez.</p>
    </>
  );
}
