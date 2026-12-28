import { useEffect, useState } from 'react';
import { api } from '../api';
import { useApi } from '../hooks';
import { Card, Empty, ErrorBox, Loading } from '../components/all';
import { bytes, dt } from '../format';
import { useDeviceSelection } from '../deviceSelection';

interface Template { id: string; nameTr: string; nameEn: string; descriptionTr: string }
interface FileRec { id: number; ts: string; name: string; template: string; format: string; size: number; scheduleId?: string | null; createdBy?: string | null }
interface Schedule {
  id: string; name: string; enabled: boolean; templates: string[]; frequency: string; time: string; weekday: number; monthDay: number;
  formats: string[]; lang: string; deviceIds?: number[] | null; recipients: string; lastRun?: string | null; lastResult?: string | null;
}

const FREQ: Record<string, string> = { daily: 'Her gün (son 24 saat)', weekly: 'Her hafta (son 7 gün)', monthly: 'Her ay (son 30 gün)' };
const DAYS = ['Pazartesi', 'Salı', 'Çarşamba', 'Perşembe', 'Cuma', 'Cumartesi', 'Pazar'];
const FMT: Record<string, string> = { pdf: 'PDF', xlsx: 'Excel', html: 'HTML' };

export function Reports({ isAdmin }: { isAdmin: boolean }) {
  const tpl = useApi<{ templates: Template[]; pdfAvailable: boolean }>('/api/reports/templates');
  const files = useApi<FileRec[]>('/api/reports/files', 30_000);
  const sel = useDeviceSelection();
  const [template, setTemplate] = useState('executive');
  const [hours, setHours] = useState(24);
  const [lang, setLang] = useState('tr');
  const [formats, setFormats] = useState<string[]>(['pdf', 'xlsx']);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  if (tpl.error) return <ErrorBox error={tpl.error} />;
  if (!tpl.data) return <Loading />;
  const t = tpl.data.templates;

  const generate = async () => {
    setBusy(true); setMsg(null);
    try {
      const r = await api.post<{ files: { id: number; format: string }[] }>('/api/reports/generate', {
        template, hours, lang, formats, deviceIds: sel.filtered ? sel.selected.map((d) => d.id) : null,
      });
      files.reload();
      const pdf = r.files.find((f) => f.format === 'pdf') ?? r.files.find((f) => f.format === 'html');
      if (pdf) window.open(`/api/reports/files/${pdf.id}/download?inline=true`, '_blank');
      setMsg(`${r.files.length} dosya oluşturuldu.`);
    } catch (e) { setMsg(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
  };

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Raporlar</h2>
          <p className="muted">Hazır rapor şablonları; PDF, Excel veya HTML. Zamanlanmış raporlar belirlenen saatte e-postayla gönderilir. Türkçe ve İngilizce.</p>
        </div>
        {sel.picker}
      </div>
      <div className="grid2">
        <Card title="Rapor oluştur">
          <div className="tpl-grid">
            {t.map((x) => (
              <div key={x.id} className={`tpl${template === x.id ? ' on' : ''}`} onClick={() => setTemplate(x.id)}>
                <b>{lang === 'en' ? x.nameEn : x.nameTr}</b>
                <div className="muted small">{x.descriptionTr}</div>
              </div>
            ))}
          </div>
          <div className="form" style={{ marginTop: 12 }}>
            <div className="row3">
              <label>Dönem
                <select value={hours} onChange={(e) => setHours(Number(e.target.value))}>
                  <option value={24}>Son 24 saat</option><option value={168}>Son 7 gün</option><option value={720}>Son 30 gün</option><option value={2160}>Son 90 gün</option>
                </select>
              </label>
              <label>Dil
                <select value={lang} onChange={(e) => setLang(e.target.value)}><option value="tr">Türkçe</option><option value="en">English</option></select>
              </label>
              <label>Biçim
                <div style={{ display: 'flex', gap: 10, paddingTop: 6 }}>
                  {Object.entries(FMT).map(([k, l]) => (
                    <label key={k} className="check"><input type="checkbox" checked={formats.includes(k)} onChange={(e) => setFormats(e.target.checked ? [...formats, k] : formats.filter((f) => f !== k))} /> {l}</label>
                  ))}
                </div>
              </label>
            </div>
            {!tpl.data.pdfAvailable && formats.includes('pdf') && <div className="warn-box small">Sunucuda Microsoft Edge veya Chrome bulunamadı; PDF üretilemez. Excel/HTML seçin.</div>}
            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <button className="btn primary" disabled={busy || formats.length === 0} onClick={generate} type="button">{busy ? 'Hazırlanıyor…' : 'Raporu oluştur'}</button>
              {msg && <span className="muted">{msg}</span>}
            </div>
          </div>
        </Card>
        <Card title="Rapor arşivi">
          {!files.data ? <Loading /> : files.data.length === 0 ? <Empty text="Henüz rapor yok." /> : (
            <div className="table-wrap" style={{ maxHeight: 460 }}>
              <table className="logs compact">
                <thead><tr><th>Rapor</th><th>Biçim</th><th>Boyut</th><th></th></tr></thead>
                <tbody>{files.data.map((f) => (
                  <tr key={f.id}>
                    <td className="wrap">{f.name}<div className="muted small">{f.scheduleId ? 'zamanlanmış' : f.createdBy ?? ''}</div></td>
                    <td><span className="chip">{FMT[f.format] ?? f.format}</span></td>
                    <td className="small">{bytes(f.size)}</td>
                    <td style={{ whiteSpace: 'nowrap' }}>
                      {(f.format === 'pdf' || f.format === 'html') && <a href={`/api/reports/files/${f.id}/download?inline=true`} target="_blank" rel="noreferrer">Aç</a>}{' '}
                      <a href={`/api/reports/files/${f.id}/download`}>İndir</a>{' '}
                      {isAdmin && <a className="muted" onClick={async () => { await api.del(`/api/reports/files/${f.id}`); files.reload(); }}>Sil</a>}
                    </td>
                  </tr>
                ))}</tbody>
              </table>
            </div>
          )}
        </Card>
      </div>
      <Schedules templates={t} isAdmin={isAdmin} />
    </>
  );
}

function Schedules({ templates, isAdmin }: { templates: Template[]; isAdmin: boolean }) {
  const { data, error, reload } = useApi<Schedule[]>('/api/reports/schedules');
  const sel = useDeviceSelection();
  const [list, setList] = useState<Schedule[] | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  useEffect(() => { if (data) setList(data); }, [data]);
  if (error) return <ErrorBox error={error} />;
  if (!list) return <Loading />;
  const upd = (i: number, p: Partial<Schedule>) => setList(list.map((x, n) => (n === i ? { ...x, ...p } : x)));
  const save = async () => {
    setMsg(null);
    try { setList(await api.put<Schedule[]>('/api/reports/schedules', list)); setMsg('Kaydedildi.'); }
    catch (e) { setMsg(e instanceof Error ? e.message : String(e)); }
  };

  return (
    <Card title="Zamanlanmış raporlar (e-postayla)" actions={isAdmin && <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
      {msg && <span className={msg === 'Kaydedildi.' ? 'muted' : 'danger-text'}>{msg}</span>}
      <button className="btn ghost" type="button" onClick={() => setList([...list, { id: '', name: 'Günlük yönetici özeti', enabled: true, templates: ['executive'], frequency: 'daily', time: '08:00', weekday: 1, monthDay: 1, formats: ['pdf'], lang: 'tr', recipients: '' }])}>+ Zamanlama ekle</button>
      <button className="btn primary" type="button" onClick={save}>Kaydet</button>
    </div>}>
      {list.length === 0 ? <p className="muted">Zamanlanmış rapor yok. Örnek: her sabah 08:00'de "Yönetici özeti" PDF'i BT yöneticisine.</p> : list.map((s, i) => (
        <div key={s.id || i} className="schedule">
          <div className="row3">
            <label className="check" style={{ alignSelf: 'end' }}><input type="checkbox" checked={s.enabled} disabled={!isAdmin} onChange={(e) => upd(i, { enabled: e.target.checked })} /> Aktif</label>
            <label>Ad<input value={s.name} disabled={!isAdmin} onChange={(e) => upd(i, { name: e.target.value })} /></label>
            <label>Alıcılar (virgülle)<input value={s.recipients} disabled={!isAdmin} onChange={(e) => upd(i, { recipients: e.target.value })} placeholder="bt@firma.com.tr" /></label>
          </div>
          <div className="row3">
            <label>Sıklık
              <select value={s.frequency} disabled={!isAdmin} onChange={(e) => upd(i, { frequency: e.target.value })}>
                {Object.entries(FREQ).map(([k, l]) => <option key={k} value={k}>{l}</option>)}
              </select>
            </label>
            <label>{s.frequency === 'weekly' ? 'Gün ve saat' : s.frequency === 'monthly' ? 'Ayın günü ve saat' : 'Saat'}
              <div style={{ display: 'flex', gap: 6 }}>
                {s.frequency === 'weekly' && <select value={s.weekday} disabled={!isAdmin} onChange={(e) => upd(i, { weekday: Number(e.target.value) })}>{DAYS.map((d, n) => <option key={d} value={n + 1}>{d}</option>)}</select>}
                {s.frequency === 'monthly' && <input type="number" min={1} max={28} value={s.monthDay} disabled={!isAdmin} style={{ width: 70 }} onChange={(e) => upd(i, { monthDay: Number(e.target.value) })} />}
                <input type="time" value={s.time} disabled={!isAdmin} onChange={(e) => upd(i, { time: e.target.value })} />
              </div>
            </label>
            <label>Biçim / dil
              <div style={{ display: 'flex', gap: 10, paddingTop: 6, flexWrap: 'wrap' }}>
                {Object.entries(FMT).map(([k, l]) => <label key={k} className="check"><input type="checkbox" disabled={!isAdmin} checked={s.formats.includes(k)} onChange={(e) => upd(i, { formats: e.target.checked ? [...s.formats, k] : s.formats.filter((f) => f !== k) })} /> {l}</label>)}
                <select value={s.lang} disabled={!isAdmin} onChange={(e) => upd(i, { lang: e.target.value })}><option value="tr">TR</option><option value="en">EN</option></select>
              </div>
            </label>
          </div>
          <div className="tpl-checks">
            {templates.map((x) => <label key={x.id} className="check"><input type="checkbox" disabled={!isAdmin} checked={s.templates.includes(x.id)} onChange={(e) => upd(i, { templates: e.target.checked ? [...s.templates, x.id] : s.templates.filter((t) => t !== x.id) })} /> {x.nameTr}</label>)}
          </div>
          <div className="small muted" style={{ display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
            <span>Cihazlar: {s.deviceIds?.length ? sel.devices?.filter((d) => s.deviceIds!.includes(d.id)).map((d) => d.name).join(', ') : 'tümü'}</span>
            {isAdmin && sel.filtered && <a onClick={() => upd(i, { deviceIds: sel.selected.map((d) => d.id) })}>Şu an seçili cihazları kullan</a>}
            {isAdmin && s.deviceIds?.length ? <a onClick={() => upd(i, { deviceIds: null })}>Tüm cihazlar</a> : null}
            <span>Son çalışma: {s.lastRun ? `${dt(s.lastRun)} — ${s.lastResult}` : 'henüz yok'}</span>
            {isAdmin && s.id && <a onClick={async () => { setMsg('Gönderiliyor…'); try { const r = await api.post<{ result: string }>(`/api/reports/schedules/${s.id}/run`); setMsg(r.result); reload(); } catch (e) { setMsg(e instanceof Error ? e.message : String(e)); } }}>Şimdi gönder</a>}
            {isAdmin && <a className="danger-text" onClick={() => setList(list.filter((_, n) => n !== i))}>Sil</a>}
          </div>
        </div>
      ))}
      <p className="muted small">E-posta, FortiGate Alerts → Bildirimler'deki SMTP ayarlarıyla gönderilir. PDF için sunucuda Microsoft Edge (Windows'ta hazır gelir) kullanılır.</p>
    </Card>
  );
}
