import { useMemo, useRef, useState } from 'react';
import { api } from '../../api';
import { useApi } from '../../hooks';
import { Card, Empty, ErrorBox, Loading } from '../../components/all';
import { dt, num } from '../../format';
import { Kpi } from '../noc/Sla';

type Sev = 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';
interface Finding { check: string; severity: Sev; category: string; title: string; target: string; detail: string; fix: string; key: string }
interface Row { id: number; device: string; ts: string; by?: string | null; fileName?: string | null; model?: string | null; version?: string | null; score: number; critical: number; high: number; medium: number; low: number }
interface Detail {
  id: number; device: string; ts: string; by?: string | null; fileName?: string | null; sha256: string; score: number;
  result: { hostname?: string | null; model?: string | null; version?: string | null; build?: string | null; vdoms: number; policies: number; disabledPolicies: number; addresses: number; vips: number; tunnels: number; admins: number; wanInterfaces: string[]; findings: Finding[] };
  accepts: { key: string; note: string; by?: string | null; ts: string }[];
  previousId?: number | null; previousTs?: string | null; newKeys: string[];
  resolved: { title: string; target: string; severity: Sev }[];
  cves?: { total: number; kev: number } | null;
}
interface Change { kind: 'added' | 'removed' | 'changed' | 'moved'; path: string; key?: string | null; old?: string | null; new?: string | null }

const SEV: Record<Sev, { label: string; cls: string }> = {
  Critical: { label: 'Kritik', cls: 'sev-critical' }, High: { label: 'Yüksek', cls: 'sev-high' }, Medium: { label: 'Orta', cls: 'sev-medium' },
  Low: { label: 'Düşük', cls: 'sev-low' }, Info: { label: 'Bilgi', cls: 'sev-info' },
};
const KIND = { added: 'Eklendi', removed: 'Silindi', changed: 'Değişti', moved: 'Sırası değişti' } as const;
const scoreTone = (s: number) => (s >= 80 ? 'ok' : s >= 50 ? 'warn' : 'danger') as 'ok' | 'warn' | 'danger';
const msgOf = (e: unknown) => (e instanceof Error ? e.message : String(e));

export function ConfigAudit({ isAdmin, params, nav }: { isAdmin: boolean; params: Record<string, string>; nav: (p: string, params?: Record<string, string>) => void }) {
  const { data, error, reload } = useApi<{ rows: Row[]; devices: string[] }>(isAdmin ? '/api/config-audit' : null);
  const [device, setDevice] = useState('');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const file = useRef<HTMLInputElement>(null);
  if (!isAdmin) return <Empty text="Bu sayfa güvenlik duvarının zayıf noktalarını gösterdiği için yalnızca yöneticilere açıktır." />;
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;

  const upload = async (f: File | undefined) => {
    if (!f) return;
    setMsg(null);
    if (f.size > 20 * 1024 * 1024) { setMsg('Dosya çok büyük (en çok 20 MB).'); return; }
    setBusy(true);
    try {
      const r = await api.post<{ id: number }>('/api/config-audit', { device: device.trim() || null, fileName: f.name, content: await f.text() });
      nav('confaudit', { id: String(r.id) });
    } catch (e) { setMsg(msgOf(e)); } finally { setBusy(false); if (file.current) file.current.value = ''; }
  };
  const id = params.id ? Number(params.id) : data.rows[0]?.id;

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Yapılandırma Denetimi</h2>
          <p className="muted">FortiGate yedeğindeki kuralları ve güvenlik ayarlarını inceler. Cihaza bağlanmaz, hiçbir ayarı değiştirmez.</p>
        </div>
      </div>
      <Card title="Yedek yükle" className="no-print">
        <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
          <input list="ca-devices" placeholder="Cihaz adı (boşsa yedekten alınır)" aria-label="Cihaz adı" value={device} maxLength={80} onChange={(e) => setDevice(e.target.value)} style={{ minWidth: 260 }} />
          <datalist id="ca-devices">{[...new Set([...data.devices, ...data.rows.map((r) => r.device)])].map((d) => <option key={d} value={d} />)}</datalist>
          <input ref={file} type="file" accept=".conf,.txt,.cfg" style={{ display: 'none' }} onChange={(e) => upload(e.target.files?.[0])} />
          <button className="btn primary" type="button" disabled={busy} onClick={() => file.current?.click()}>{busy ? 'İnceleniyor…' : '.conf dosyası seç'}</button>
        </div>
        {msg && <div className="warn-box" style={{ marginTop: 10 }}>{msg}</div>}
        <p className="muted small">Yedeği FortiGate'te sağ üstteki kullanıcı menüsünden Configuration &gt; Backup ile, şifreleme kapalı olarak alın. Aynı cihaz için hep aynı adı kullanın; böylece önceki yedekle karşılaştırılır.
          Yedeğin kendisi saklanmaz; parola, anahtar ve sertifikalar okunurken atılır.</p>
      </Card>
      {id ? <Report key={id} id={id} rows={data.rows} nav={nav} reloadList={reload} /> : <Card><Empty text="Henüz denetim yok. İlk yedeği yükleyin." /></Card>}
      {data.rows.length > 0 && (
        <Card title="Denetim geçmişi" className="no-print">
          <div className="table-wrap"><table className="logs">
            <thead><tr><th>Tarih</th><th>Cihaz</th><th>FortiOS</th><th className="right">Puan</th><th className="right">Kritik</th><th className="right">Yüksek</th><th className="right">Orta</th><th className="right">Düşük</th><th>Yükleyen</th><th /></tr></thead>
            <tbody>{data.rows.map((r) => (
              <tr key={r.id} className="clickable" onClick={() => nav('confaudit', { id: String(r.id) })}>
                <td>{r.id === id ? <b>{dt(r.ts)}</b> : dt(r.ts)}</td><td>{r.device}</td><td className="mono">{r.version ?? '—'}</td>
                <td className="right"><b>{r.score}</b></td><td className="right">{r.critical}</td><td className="right">{r.high}</td><td className="right">{r.medium}</td><td className="right">{r.low}</td><td>{r.by ?? '—'}</td>
                <td className="right"><button className="btn small ghost" type="button" onClick={async (e) => {
                  e.stopPropagation();
                  if (!window.confirm(`${r.device} için ${dt(r.ts)} tarihli denetim silinsin mi?`)) return;
                  try { await api.del(`/api/config-audit/${r.id}`); if (r.id === id && params.id) nav('confaudit'); else reload(); } catch (x) { setMsg(msgOf(x)); }
                }}>Sil</button></td>
              </tr>))}</tbody></table></div>
        </Card>
      )}
    </>
  );
}

function Report({ id, rows, nav, reloadList }: { id: number; rows: Row[]; nav: (p: string, params?: Record<string, string>) => void; reloadList: () => void }) {
  const { data, error, reload } = useApi<Detail>(`/api/config-audit/${id}`);
  const [sev, setSev] = useState<Sev | ''>('');
  const [cat, setCat] = useState('');
  const [q, setQ] = useState('');
  const [showAccepted, setShowAccepted] = useState(false);
  const [openKey, setOpenKey] = useState<string | null>(null);
  const [note, setNote] = useState('');
  const [msg, setMsg] = useState<string | null>(null);
  const accepted = useMemo(() => new Map((data?.accepts ?? []).map((a) => [a.key, a])), [data]);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const r = data.result;
  const open = r.findings.filter((f) => !accepted.has(f.key));
  const count = (s: Sev) => open.filter((f) => f.severity === s).length;
  const isNew = new Set(data.newKeys);
  const text = q.trim().toLocaleLowerCase('tr');
  const list = r.findings.filter((f) => accepted.has(f.key) === showAccepted && (!sev || f.severity === sev) && (!cat || f.category === cat)
    && (!text || `${f.title} ${f.target} ${f.detail}`.toLocaleLowerCase('tr').includes(text)));
  const act = async (url: string, key: string) => {
    setMsg(null);
    try { await api.post(url, { device: data.device, key, note }); setOpenKey(null); setNote(''); reload(); reloadList(); } catch (e) { setMsg(msgOf(e)); }
  };
  const toggle = (s: Sev) => () => setSev(sev === s ? '' : s);

  return (
    <>
      <div className="page-head">
        <div>
          <h3 style={{ margin: 0 }}>{data.device}</h3>
          <p className="muted small">{r.model ?? 'Model bilinmiyor'} · FortiOS {r.version ?? 'bilinmiyor'}{r.build ? ` (build ${r.build})` : ''} · {dt(data.ts)} · {r.policies} kural ({r.disabledPolicies} kapalı), {r.addresses} adres, {r.vips} VIP, {r.tunnels} VPN tüneli · internet arayüzü: {r.wanInterfaces.join(', ') || 'bulunamadı'}</p>
        </div>
        <div style={{ display: 'flex', gap: 8 }} className="no-print">
          <a className="btn" href={`/api/config-audit/${id}/report?format=pdf`}>PDF indir</a>
          <a className="btn" href={`/api/config-audit/${id}/report?format=html`}>HTML indir</a>
        </div>
      </div>
      <div className="kpis">
        <Kpi label="Xenon puanı (100 üzerinden)" value={String(data.score)} tone={scoreTone(data.score)} />
        <Kpi label="Kritik" value={num(count('Critical'))} tone={count('Critical') ? 'danger' : 'ok'} onClick={toggle('Critical')} />
        <Kpi label="Yüksek" value={num(count('High'))} tone={count('High') ? 'danger' : 'ok'} onClick={toggle('High')} />
        <Kpi label="Orta" value={num(count('Medium'))} tone={count('Medium') ? 'warn' : 'ok'} onClick={toggle('Medium')} />
        <Kpi label="Düşük" value={num(count('Low'))} onClick={toggle('Low')} />
        <Kpi label="Kabul edilen" value={num(r.findings.length - open.length)} onClick={() => setShowAccepted(!showAccepted)} />
      </div>
      {data.cves && data.cves.total > 0 && <p className="small">FortiOS {r.version} sürümünü etkileyen {num(data.cves.total)} kayıtlı açık var{data.cves.kev ? `, ${data.cves.kev} tanesi saldırılarda kullanılıyor` : ''}. <a onClick={() => nav('vulns')}>Zafiyetler sayfası →</a></p>}
      {data.previousId && (data.newKeys.length > 0 || data.resolved.length > 0) && (
        <Card title={`Önceki denetime göre (${dt(data.previousTs!)})`}>
          <p>{data.newKeys.length} yeni bulgu, {data.resolved.length} kapanan bulgu.</p>
          {data.resolved.length > 0 && <ul>{data.resolved.map((x, i) => <li key={i} className="small"><span className="pill good">kapandı</span> {x.title} — {x.target}</li>)}</ul>}
        </Card>
      )}
      <Card title={showAccepted ? 'Kabul edilen riskler' : 'Bulgular'} actions={
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', justifyContent: 'flex-end' }} className="no-print">
          <input placeholder="Ara: kural, arayüz…" aria-label="Bulgularda ara" value={q} onChange={(e) => setQ(e.target.value)} />
          <select aria-label="Önem" value={sev} onChange={(e) => setSev(e.target.value as Sev | '')}><option value="">Tüm önemler</option>{(Object.keys(SEV) as Sev[]).map((s) => <option key={s} value={s}>{SEV[s].label}</option>)}</select>
          <select aria-label="Bölüm" value={cat} onChange={(e) => setCat(e.target.value)}><option value="">Tüm bölümler</option>{[...new Set(r.findings.map((f) => f.category))].map((c) => <option key={c}>{c}</option>)}</select>
          <label className="check small"><input type="checkbox" checked={showAccepted} onChange={(e) => setShowAccepted(e.target.checked)} /> Kabul edilenler</label>
        </div>}>
        {msg && <div className="warn-box" style={{ marginBottom: 10 }}>{msg}</div>}
        {list.length === 0 ? <Empty text="Filtreye uyan bulgu yok." /> : (
          <div className="table-wrap"><table className="logs">
            <thead><tr><th>Önem</th><th>Bulgu</th><th>Nerede</th><th>Açıklama ve öneri</th><th /></tr></thead>
            <tbody>{list.map((f) => {
              const a = accepted.get(f.key);
              return (
                <tr key={f.key}>
                  <td><span className={`sev ${SEV[f.severity].cls}`}>{SEV[f.severity].label}</span></td>
                  <td className="wrap"><b>{f.title}</b>{isNew.has(f.key) && <span className="pill bad" style={{ marginLeft: 6 }}>yeni</span>}<div className="muted small">{f.category} · {f.check}</div></td>
                  <td className="wrap">{f.target}</td>
                  <td className="wrap small">{f.detail}<div style={{ marginTop: 6 }}><b>Öneri:</b> {f.fix}</div>
                    {a && <div className="muted" style={{ marginTop: 6 }}>Kabul gerekçesi: {a.note} ({a.by ?? '—'}, {dt(a.ts)})</div>}
                    {openKey === f.key && (
                      <form style={{ display: 'flex', gap: 6, marginTop: 8 }} onSubmit={(e) => { e.preventDefault(); act('/api/config-audit/accept', f.key); }}>
                        <input autoFocus required maxLength={500} placeholder="Neden kabul ediyorsunuz?" aria-label="Kabul gerekçesi" value={note} onChange={(e) => setNote(e.target.value)} style={{ flex: 1 }} />
                        <button className="btn small primary" type="submit">Kaydet</button>
                        <button className="btn small ghost" type="button" onClick={() => setOpenKey(null)}>Vazgeç</button>
                      </form>)}
                  </td>
                  <td className="no-print">{a ? <button className="btn small ghost" type="button" onClick={() => act('/api/config-audit/unaccept', f.key)}>Geri al</button>
                    : openKey !== f.key && <button className="btn small ghost" type="button" title="Bu riski gerekçesiyle kabul et; puana sayılmaz" onClick={() => { setOpenKey(f.key); setNote(''); }}>Kabul et</button>}</td>
                </tr>);
            })}</tbody></table></div>
        )}
      </Card>
      <Diff id={id} device={data.device} rows={rows} previousId={data.previousId ?? undefined} />
      <p className="muted small">Yedekte yazmayan ayarlar için FortiOS 7.4 varsayılanları esas alındı. Puan Xenon'un kendi değerlendirmesidir, resmî uyumluluk puanı değildir. Bir ayarı değiştirmeden önce yedek alın.</p>
    </>
  );
}

function Diff({ id, device, rows, previousId }: { id: number; device: string; rows: Row[]; previousId?: number }) {
  const others = rows.filter((r) => r.id !== id);
  const [withId, setWithId] = useState<number | ''>(previousId ?? '');
  const { data, error } = useApi<{ changes: Change[]; truncated: boolean }>(withId ? `/api/config-audit/${id}/diff?with=${withId}` : null);
  if (others.length === 0) return null;
  return (
    <Card title="Yedekler arasındaki farklar" actions={
      <select className="no-print" aria-label="Karşılaştırılacak yedek" value={withId} onChange={(e) => setWithId(e.target.value ? Number(e.target.value) : '')}>
        <option value="">Karşılaştırılacak yedeği seçin</option>
        {others.map((r) => <option key={r.id} value={r.id}>{r.device === device ? '' : r.device + ' · '}{dt(r.ts)}</option>)}
      </select>}>
      {error ? <ErrorBox error={error} /> : !withId ? <Empty text="Bir yedek seçin." /> : !data ? <Loading /> : data.changes.length === 0 ? <Empty text="İki yedek arasında ayar farkı yok." /> : (
        <>
          {data.truncated && <p className="warn-text small">Çok fazla fark var; ilk {data.changes.length} tanesi gösteriliyor.</p>}
          <div className="table-wrap" style={{ maxHeight: 520, overflow: 'auto' }}><table className="logs">
            <thead><tr><th>Değişiklik</th><th>Yer</th><th>Ayar</th><th>Eski</th><th>Yeni</th></tr></thead>
            <tbody>{data.changes.map((c, i) => (
              <tr key={i}><td><span className={`pill ${c.kind === 'added' ? 'good' : c.kind === 'removed' ? 'bad' : ''}`}>{KIND[c.kind]}</span></td>
                <td className="wrap">{c.path}</td><td className="mono">{c.key ?? '—'}</td><td className="wrap mono small">{c.old ?? '—'}</td><td className="wrap mono small">{c.new ?? '—'}</td></tr>))}</tbody></table></div>
        </>
      )}
      <p className="muted small">Parola, anahtar ve sertifika değişiklikleri burada gösterilmez.</p>
    </Card>
  );
}
