import { useState } from 'react';
import { api, qs } from '../api';
import { useApi } from '../hooks';
import { KbHint } from './soc/Kb';
import { Card, Empty, ErrorBox, Loading } from '../components/all';
import { dt, num } from '../format';
import type { AlertRow } from './Alerts';

type Level = 'Info' | 'Warning' | 'Critical';
interface Incident {
  id: number; created: string; updated: string; title: string; severity: Level; status: string; assignee?: string | null;
  description?: string | null; createdBy?: string | null; key?: string | null; mitre?: string | null; closed?: string | null; alertCount: number;
}
interface Note { id: number; ts: string; author?: string | null; kind: string; text: string }

export const STATUS_LABEL: Record<string, string> = { open: 'Açık', investigating: 'İnceleniyor', resolved: 'Çözüldü', closed: 'Kapandı' };
const LEVEL_LABEL: Record<Level, string> = { Info: 'Bilgi', Warning: 'Uyarı', Critical: 'Kritik' };

export function Incidents({ params, nav }: { params?: Record<string, string>; nav: (p: string, params?: Record<string, string>) => void }) {
  const [status, setStatus] = useState('active');
  const { data, error, reload } = useApi<{ open: number; investigating: number; resolvedToday: number; rows: Incident[] }>(`/api/incidents${qs({ status })}`, 20_000);
  const selected = params?.id ? Number(params.id) : null;
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Vakalar</h2>
          <p className="muted">Uyarıları vakalarda toplayın, sorumlu atayın, notlarla inceleyin. Otomasyon ciddi tehditlerde vakayı kendisi açar.</p>
        </div>
        <button className="btn primary" type="button" onClick={async () => {
          const title = prompt('Yeni vaka başlığı');
          if (!title) return;
          const r = await api.post<{ id: number }>('/api/incidents', { title, severity: 'Warning' });
          reload();
          nav('incidents', { id: String(r.id) });
        }}>+ Yeni vaka</button>
      </div>
      <div className="stats">
        <div className={`stat ${data.open > 0 ? 'danger' : 'ok'}`}><span className="stat-value">{num(data.open)}</span><span className="stat-label">Açık</span></div>
        <div className={`stat ${data.investigating > 0 ? 'warn' : ''}`}><span className="stat-value">{num(data.investigating)}</span><span className="stat-label">İnceleniyor</span></div>
        <div className="stat ok"><span className="stat-value">{num(data.resolvedToday)}</span><span className="stat-label">Son 24 saatte kapanan</span></div>
      </div>
      <div className={selected ? 'split' : ''}>
        <Card title="Vaka listesi" actions={
          <div className="seg small-seg">
            {[['active', 'Aktif'], ['open', 'Açık'], ['investigating', 'İnceleniyor'], ['resolved', 'Çözüldü'], ['closed', 'Kapandı'], ['', 'Tümü']].map(([k, l]) => (
              <button key={k} type="button" className={status === k ? 'on' : ''} onClick={() => setStatus(k)}>{l}</button>
            ))}
          </div>
        }>
          {data.rows.length === 0 ? <Empty text="Bu filtrede vaka yok." /> : (
            <div className="table-wrap"><table className="logs">
              <thead><tr><th>#</th><th>Başlık</th><th>Önem</th><th>Durum</th><th>Atanan</th><th>Uyarı</th><th>Güncelleme</th></tr></thead>
              <tbody>
                {data.rows.map((i) => (
                  <tr key={i.id} className={`clickable${selected === i.id ? ' sel' : ''}`} onClick={() => nav('incidents', { id: String(i.id) })}>
                    <td>{i.id}</td>
                    <td className="wrap"><b>{i.title}</b></td>
                    <td><span className={`pill lvl-${i.severity}`}>{LEVEL_LABEL[i.severity]}</span></td>
                    <td><span className={`st st-${i.status}`}>{STATUS_LABEL[i.status] ?? i.status}</span></td>
                    <td>{i.assignee ?? <span className="muted">—</span>}</td>
                    <td>{num(i.alertCount)}</td>
                    <td className="small">{dt(i.updated)}</td>
                  </tr>
                ))}
              </tbody>
            </table></div>
          )}
        </Card>
        {selected && <IncidentDetail key={selected} id={selected} onChange={reload} onClose={() => nav('incidents')} nav={nav} />}
      </div>
    </>
  );
}

function IncidentDetail({ id, onChange, onClose, nav }: { id: number; onChange: () => void; onClose: () => void; nav: (p: string, params?: Record<string, string>) => void }) {
  const { data, error, reload } = useApi<{ incident: Incident; notes: Note[]; alerts: AlertRow[] }>(`/api/incidents/${id}`);
  const users = useApi<string[]>('/api/users/names');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Card><Loading /></Card>;
  const i = data.incident;

  const update = async (patch: Record<string, unknown>) => {
    setMsg(null);
    try { await api.put(`/api/incidents/${id}`, patch); reload(); onChange(); }
    catch (e) { setMsg(e instanceof Error ? e.message : String(e)); }
  };
  const addNote = async () => {
    if (!note.trim()) return;
    setBusy('note');
    try { await api.post(`/api/incidents/${id}/notes`, { text: note }); setNote(''); reload(); onChange(); }
    finally { setBusy(null); }
  };
  const ai = async () => {
    setBusy('ai'); setMsg(null);
    try { await api.post(`/api/incidents/${id}/ai`); reload(); }
    catch (e) { setMsg(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(null); }
  };

  return (
    <Card title={<>Vaka #{i.id}</>} actions={<a className="muted" onClick={onClose}>Kapat ✕</a>} className="incident-detail">
      <div className="form">
        <input className="title-input" defaultValue={i.title} onBlur={(e) => e.target.value !== i.title && update({ title: e.target.value })} />
        <div className="row3">
          <label>Durum
            <select value={i.status} onChange={(e) => update({ status: e.target.value })}>
              {Object.entries(STATUS_LABEL).map(([k, l]) => <option key={k} value={k}>{l}</option>)}
            </select>
          </label>
          <label>Önem
            <select value={i.severity} onChange={(e) => update({ severity: e.target.value })}>
              {Object.entries(LEVEL_LABEL).map(([k, l]) => <option key={k} value={k}>{l}</option>)}
            </select>
          </label>
          <label>Atanan
            <input list="xenon-users" defaultValue={i.assignee ?? ''} placeholder="kullanıcı adı" onBlur={(e) => e.target.value !== (i.assignee ?? '') && update({ assignee: e.target.value })} />
            <datalist id="xenon-users">{(users.data ?? []).map((u) => <option key={u} value={u} />)}</datalist>
          </label>
        </div>
        <label>Açıklama
          <textarea rows={3} defaultValue={i.description ?? ''} onBlur={(e) => e.target.value !== (i.description ?? '') && update({ description: e.target.value })} />
        </label>
        <div className="small muted">
          Açılış {dt(i.created)}{i.createdBy ? ` · ${i.createdBy}` : ' · otomasyon'}{i.key ? ` · kaynak ${i.key}` : ''}
          {i.mitre && <> · MITRE {(i.mitre ?? '').split(',').map((t) => <a key={t} className="mitre-chip" onClick={() => nav('alerts', { mitre: t })}>{t}</a>)}</>}
        </div>
        {msg && <div className="error">{msg}</div>}
        <KbHint ruleIds={Array.from(new Set(data.alerts.map((a) => a.ruleId)))} nav={nav} />
      </div>

      <h4 className="sub" style={{ marginTop: 16 }}>Bağlı uyarılar ({data.alerts.length})</h4>
      {data.alerts.length === 0 ? <p className="muted small">Bağlı uyarı yok. Alarmlar sayfasında uyarıları seçip "vaka aç" ile ya da otomasyonla eklenir.</p> : (
        <table className="logs compact">
          <tbody>
            {data.alerts.map((a) => (
              <tr key={a.id}>
                <td className="small" style={{ whiteSpace: 'nowrap' }}>{dt(a.ts)}</td>
                <td><span className={`pill lvl-${a.level}`}>{a.ruleName}</span></td>
                <td className="wrap small">{a.message}</td>
                <td><a className="muted small" title="Vakadan çıkar" onClick={async () => { await api.post(`/api/incidents/${id}/alerts/remove`, { alertIds: [a.id] }); reload(); onChange(); }}>çıkar</a></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <h4 className="sub" style={{ marginTop: 16 }}>Zaman çizelgesi ve notlar</h4>
      <div className="timeline">
        {data.notes.map((n) => (
          <div key={n.id} className={`tl-item tl-${n.kind}`}>
            <div className="tl-head"><b>{n.author ?? 'Sistem'}</b> <span className="muted small">{dt(n.ts)}</span>
              {n.kind === 'ai' && <span className="chip" style={{ marginLeft: 6 }}>Yapay zekâ</span>}</div>
            <div className="tl-text">{n.text}</div>
          </div>
        ))}
      </div>
      <div className="form" style={{ marginTop: 10 }}>
        <textarea rows={3} placeholder="Not ekle: yapılan inceleme, alınan önlem…" value={note} onChange={(e) => setNote(e.target.value)} />
        <div style={{ display: 'flex', gap: 8 }}>
          <button className="btn primary" disabled={busy !== null || !note.trim()} onClick={addNote} type="button">Not ekle</button>
          <button className="btn ghost" disabled={busy !== null} onClick={ai} type="button">{busy === 'ai' ? 'Yapay zekâ inceliyor…' : 'Yapay zekâya inceletip not düş'}</button>
          {i.status !== 'resolved' && i.status !== 'closed' && <button className="btn ghost" onClick={() => update({ status: 'resolved' })} type="button">Çözüldü olarak işaretle</button>}
        </div>
      </div>
    </Card>
  );
}
