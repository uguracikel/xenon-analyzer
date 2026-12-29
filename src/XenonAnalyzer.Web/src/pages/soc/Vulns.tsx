import { useState } from 'react';
import { api } from '../../api';
import { useApi } from '../../hooks';
import { Card, Empty, ErrorBox, Loading } from '../../components/all';
import { ago, dt, num } from '../../format';
import { Kpi } from '../noc/Sla';

interface Cve { id: string; cvss?: number | null; severity?: string | null; published?: string | null; summary?: string | null; kev: boolean; kevAdded?: string | null; ransomware: boolean }
interface FeedItem { title: string; link?: string | null; date?: string | null; summary?: string | null; cves: string[]; affects: string[] }
interface Resp {
  lastCheck?: string | null; error?: string | null; kevCount: number;
  devices: { id: number; name: string; model?: string; version?: string | null; rawVersion?: string | null }[];
  versions: Record<string, { checked: string; cves: Cve[]; error?: string | null }>;
  outbreaks: FeedItem[]; psirt: FeedItem[];
  eol: { id: number; ip?: string; hostname?: string; os?: string; who?: string; reason: string; lastSeen: string }[];
}
const SEV: Record<string, string> = { CRITICAL: 'sev-critical', HIGH: 'sev-high', MEDIUM: 'sev-medium', LOW: 'sev-low' };

export function Vulns({ isAdmin, nav }: { isAdmin: boolean; nav: (p: string, params?: Record<string, string>) => void }) {
  const { data, error, reload } = useApi<Resp>('/api/vuln');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [onlyKev, setOnlyKev] = useState(false);
  const [minCvss, setMinCvss] = useState(0);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const check = async () => {
    setBusy(true); setMsg(null);
    try { const r = await api.post<{ error?: string }>('/api/vuln/check'); setMsg(r.error ? 'Bazı kaynaklara ulaşılamadı: ' + r.error : 'Kontrol tamamlandı.'); reload(); }
    catch (e) { setMsg(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
  };
  const all = Object.values(data.versions).flatMap((v) => v.cves);
  const kev = all.filter((c) => c.kev).length;
  const crit = all.filter((c) => (c.cvss ?? 0) >= 9).length;
  return (
    <>
      <div className="page-head">
        <div>
          <h2>Zafiyetler</h2>
          <p className="muted">FortiGate'lerin FortiOS sürümlerini etkileyen açıklar (NVD), saldırganların aktif kullandığı açıklar (CISA KEV), FortiGuard Outbreak ve PSIRT duyuruları ve envanterdeki desteği bitmiş işletim sistemleri. Günde bir kez kontrol edilir.</p>
        </div>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
          <span className="muted small">Son kontrol: {data.lastCheck ? ago(data.lastCheck) : 'henüz yok'}</span>
          {isAdmin && <button className="btn primary" type="button" disabled={busy} onClick={check}>{busy ? 'Kontrol ediliyor…' : 'Şimdi kontrol et'}</button>}
        </div>
      </div>
      {msg && <p className={msg.startsWith('Kontrol') ? 'muted' : 'warn-text'}>{msg}</p>}
      {data.error && !msg && <div className="warn-box" style={{ marginBottom: 12 }}>Bazı kaynaklara ulaşılamadı: {data.error}. Xenon sunucusunun services.nvd.nist.gov, cisa.gov ve filestore.fortinet.com adreslerine HTTPS ile çıkabilmesi gerekir.</div>}
      <div className="kpis">
        <Kpi label="Aktif istismar edilen (KEV)" value={num(kev)} tone={kev ? 'danger' : 'ok'} onClick={() => setOnlyKev(!onlyKev)} />
        <Kpi label="Kritik (CVSS ≥ 9)" value={num(crit)} tone={crit ? 'warn' : 'ok'} onClick={() => setMinCvss(minCvss === 9 ? 0 : 9)} />
        <Kpi label="Toplam açık (sürümlerde)" value={num(all.length)} />
        <Kpi label="Desteği bitmiş işletim sistemi" value={`${num(data.eol.length)} cihaz`} tone={data.eol.length ? 'warn' : 'ok'} />
      </div>
      <Card title="FortiGate cihazları">
        <table className="top"><thead><tr><th>Cihaz</th><th>Model</th><th>FortiOS</th><th className="right">KEV</th><th className="right">Kritik</th><th className="right">Toplam</th></tr></thead>
          <tbody>{data.devices.map((d) => {
            const v = d.version ? data.versions[d.version] : undefined;
            return (
              <tr key={d.id}>
                <td><b>{d.name}</b></td><td>{d.model ?? '—'}</td><td className="mono">{d.rawVersion ?? <span className="muted">bilinmiyor (API bağlantısı gerekli)</span>}</td>
                <td className="right">{v ? <span className={v.cves.some((c) => c.kev) ? 'danger-text' : ''}>{v.cves.filter((c) => c.kev).length}</span> : '—'}</td>
                <td className="right">{v ? v.cves.filter((c) => (c.cvss ?? 0) >= 9).length : '—'}</td>
                <td className="right">{v ? v.cves.length : '—'}</td>
              </tr>
            );
          })}</tbody></table>
      </Card>
      {Object.entries(data.versions).map(([ver, v]) => {
        const cves = v.cves.filter((c) => (!onlyKev || c.kev) && (c.cvss ?? 0) >= minCvss);
        return (
          <Card key={ver} title={`FortiOS ${ver} sürümünü etkileyen açıklar (${v.cves.length})`} actions={
            <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
              <label className="check small"><input type="checkbox" checked={onlyKev} onChange={(e) => setOnlyKev(e.target.checked)} /> Yalnızca KEV</label>
              <select value={minCvss} onChange={(e) => setMinCvss(Number(e.target.value))}><option value={0}>Tüm CVSS</option><option value={7}>CVSS ≥ 7</option><option value={9}>CVSS ≥ 9</option></select>
            </div>}>
            {v.error && <p className="warn-text small">Son kontrol hatası: {v.error} (önceki sonuç gösteriliyor)</p>}
            {cves.length === 0 ? <Empty text={v.cves.length ? 'Filtreye uyan açık yok.' : 'Bu sürüm için kayıtlı açık bulunamadı.'} /> : (
              <div className="table-wrap">
                <table className="logs">
                  <thead><tr><th>CVE</th><th>CVSS</th><th>Aktif istismar</th><th>Yayın</th><th>Açıklama</th></tr></thead>
                  <tbody>{cves.map((c) => (
                    <tr key={c.id} className={c.kev ? 'row-down' : ''}>
                      <td className="mono"><a href={`https://nvd.nist.gov/vuln/detail/${c.id}`} target="_blank" rel="noreferrer noopener">{c.id}</a></td>
                      <td>{c.cvss != null ? <span className={`sev ${SEV[c.severity ?? ''] ?? ''}`}>{c.cvss.toFixed(1)}</span> : '—'}</td>
                      <td>{c.kev ? <span className="pill bad">KEV{c.kevAdded ? ` · ${c.kevAdded}` : ''}</span> : <span className="muted">—</span>}{c.ransomware && <span className="pill bad" style={{ marginLeft: 4 }}>fidye yazılımı</span>}</td>
                      <td className="small">{c.published ? dt(c.published).slice(0, 10) : '—'}</td>
                      <td className="small wrap">{c.summary}</td>
                    </tr>))}</tbody>
                </table>
              </div>
            )}
            <p className="muted small">Düzeltilmiş sürüm için Fortinet PSIRT duyurusuna bakın (fortiguard.com/psirt). Güncellemeden önce yapılandırma yedeği alın. <a onClick={() => nav('kb', { rule: 'vuln-kev' })}>Bilgi bankası →</a></p>
          </Card>
        );
      })}
      <div className="grid2">
        <Feed title="FortiGuard Outbreak uyarıları" items={data.outbreaks} />
        <Feed title="Fortinet PSIRT duyuruları" items={data.psirt} />
      </div>
      <Card title="Desteği bitmiş işletim sistemleri (Varlık Envanteri)">
        {data.eol.length === 0 ? <Empty text="Envanterde desteği bitmiş işletim sistemi görülmedi (FortiGate cihaz tanıma bilgisine göre)." /> : (
          <table className="logs compact"><thead><tr><th>Cihaz</th><th>IP</th><th>Kullanıcı</th><th>İşletim sistemi</th><th>Durum</th><th>Son görülme</th></tr></thead>
            <tbody>{data.eol.map((a) => (
              <tr key={a.id} className="clickable" onClick={() => nav('assets', { id: String(a.id) })}><td>{a.hostname ?? '—'}</td><td className="mono">{a.ip}</td><td>{a.who ?? '—'}</td><td>{a.os}</td><td className="warn-text small">{a.reason}</td><td className="small">{ago(a.lastSeen)}</td></tr>))}</tbody></table>
        )}
      </Card>
    </>
  );
}

function Feed({ title, items }: { title: string; items: FeedItem[] }) {
  return (
    <Card title={title}>
      {items.length === 0 ? <p className="muted">Duyuru alınamadı.</p> : (
        <div className="feed-list">
          {items.slice(0, 15).map((o, i) => (
            <div key={i} className={`feed-row${o.affects.length ? ' hit' : ''}`}>
              <div>{o.link ? <a href={o.link} target="_blank" rel="noreferrer noopener"><b>{o.title}</b></a> : <b>{o.title}</b>}
                {o.affects.length > 0 && <span className="pill bad" style={{ marginLeft: 6 }}>cihazınızı etkiliyor: {o.affects.join(', ')}</span>}</div>
              <div className="muted small">{o.date ? dt(o.date).slice(0, 10) : ''}{o.cves.length ? ` · ${o.cves.join(', ')}` : ''}</div>
              {o.summary && <div className="small">{o.summary.length > 220 ? o.summary.slice(0, 220) + '…' : o.summary}</div>}
            </div>
          ))}
        </div>
      )}
    </Card>
  );
}
