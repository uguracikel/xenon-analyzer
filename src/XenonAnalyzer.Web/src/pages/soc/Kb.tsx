import { useEffect, useState } from 'react';
import { api, qs } from '../../api';
import { useApi } from '../../hooks';
import { Card, Empty, ErrorBox, Loading } from '../../components/all';
import { dt } from '../../format';

export interface KbArticle { id: number; title: string; body: string; ruleIds?: string | null; tags?: string | null; builtIn: boolean; created: string; updated: string; author?: string | null }
interface Rule { id: string; name: string }

export function Kb({ isAdmin, params }: { isAdmin: boolean; params: Record<string, string> }) {
  const [q, setQ] = useState('');
  const [rule, setRule] = useState(params.rule ?? '');
  const { data, error, reload } = useApi<KbArticle[]>(`/api/kb${qs({ q, rule })}`);
  const rules = useApi<Rule[]>('/api/alert-rules');
  const [sel, setSel] = useState<number | null>(params.id ? Number(params.id) : null);
  const [edit, setEdit] = useState<KbArticle | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  useEffect(() => { if (data && data.length > 0 && (sel == null || !data.some((a) => a.id === sel))) setSel(data[0].id); }, [data, sel]);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const cur = data.find((a) => a.id === sel);
  const ruleName = (id: string) => rules.data?.find((r) => r.id === id)?.name ?? id;
  const save = async () => {
    if (!edit) return;
    setMsg(null);
    try {
      if (edit.id) await api.put(`/api/kb/${edit.id}`, edit);
      else { const r = await api.post<{ id: number }>('/api/kb', edit); setSel(r.id); }
      setEdit(null); reload();
    } catch (e) { setMsg(e instanceof Error ? e.message : String(e)); }
  };
  const del = async () => {
    if (!cur || !window.confirm(`"${cur.title}" silinsin mi?`)) return;
    await api.del(`/api/kb/${cur.id}`); setSel(null); reload();
  };
  return (
    <>
      <div className="page-head">
        <div>
          <h2>Bilgi Bankası</h2>
          <p className="muted">Uyarı türlerine göre müdahale adımları (SOP). Uyarı ve vaka ekranlarında ilgili makale otomatik önerilir. Hazır makaleleri kendi ortamınıza göre düzenleyebilirsiniz.</p>
        </div>
        {isAdmin && <button className="btn primary" type="button" onClick={() => setEdit({ id: 0, title: '', body: '', builtIn: false, created: '', updated: '', ruleIds: rule || null })}>+ Makale</button>}
      </div>
      <div className="split">
        <Card title={<div style={{ display: 'flex', gap: 8 }}>
          <input placeholder="Ara…" value={q} onChange={(e) => setQ(e.target.value)} style={{ flex: 1 }} />
          <select value={rule} onChange={(e) => setRule(e.target.value)} style={{ maxWidth: 200 }}><option value="">Tüm uyarılar</option>{rules.data?.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}</select>
        </div>}>
          {data.length === 0 ? <Empty text="Makale bulunamadı." /> : (
            <div className="kb-list">
              {data.map((a) => (
                <div key={a.id} className={`kb-item${a.id === sel ? ' on' : ''}`} onClick={() => setSel(a.id)}>
                  <b>{a.title}</b>
                  <div className="muted small">{(a.tags ?? '').split(',').filter(Boolean).map((t) => <span key={t} className="tag">{t.trim()}</span>)}</div>
                </div>
              ))}
            </div>
          )}
        </Card>
        {edit ? (
          <Card title={edit.id ? 'Makaleyi düzenle' : 'Yeni makale'}>
            <div className="form">
              <label>Başlık<input value={edit.title} onChange={(e) => setEdit({ ...edit, title: e.target.value })} /></label>
              <label>Adımlar / içerik<textarea rows={14} value={edit.body} onChange={(e) => setEdit({ ...edit, body: e.target.value })} placeholder={'1. ...\n2. ...'} /></label>
              <label>İlgili uyarılar
                <select multiple size={6} value={(edit.ruleIds ?? '').split(',').filter(Boolean)} onChange={(e) => setEdit({ ...edit, ruleIds: Array.from(e.target.selectedOptions).map((o) => o.value).join(',') })}>
                  {rules.data?.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
                </select></label>
              <label>Etiketler (virgülle)<input value={edit.tags ?? ''} onChange={(e) => setEdit({ ...edit, tags: e.target.value })} /></label>
              {msg && <div className="error">{msg}</div>}
              <div style={{ display: 'flex', gap: 8 }}><button className="btn primary" type="button" onClick={save}>Kaydet</button><button className="btn ghost" type="button" onClick={() => setEdit(null)}>Vazgeç</button></div>
            </div>
          </Card>
        ) : cur ? (
          <Card title={cur.title} actions={isAdmin && <div style={{ display: 'flex', gap: 8 }}><button className="btn ghost small" type="button" onClick={() => setEdit(cur)}>Düzenle</button><button className="btn ghost small danger" type="button" onClick={del}>Sil</button></div>}>
            <div className="kb-body">{cur.body.split('\n').map((l, i) => <p key={i}>{l}</p>)}</div>
            {cur.ruleIds && <div className="muted small" style={{ marginTop: 12 }}>İlgili uyarılar: {cur.ruleIds.split(',').filter(Boolean).map((r) => <span key={r} className="tag">{ruleName(r.trim())}</span>)}</div>}
            <div className="muted small" style={{ marginTop: 6 }}>Son güncelleme: {dt(cur.updated)}{cur.author ? ` · ${cur.author}` : ''}{cur.builtIn ? ' · hazır makale' : ''}</div>
          </Card>
        ) : <Card><Empty text="Bir makale seçin." /></Card>}
      </div>
    </>
  );
}

/** Uyarı / vaka ekranları için: kurala bağlı bilgi bankası makaleleri. */
export function KbHint({ ruleIds, nav }: { ruleIds: string[]; nav?: (p: string, params?: Record<string, string>) => void }) {
  const first = ruleIds.find(Boolean);
  const { data } = useApi<KbArticle[]>(first ? `/api/kb?rule=${encodeURIComponent(first)}` : null);
  if (!data || data.length === 0) return null;
  return (
    <div className="kb-hint">
      📘 Bilgi bankası: {data.map((a, i) => <span key={a.id}>{i > 0 && ', '}<a onClick={() => nav?.('kb', { id: String(a.id) })}>{a.title}</a></span>)}
    </div>
  );
}
