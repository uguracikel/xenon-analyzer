import { useEffect, useState } from 'react';
import { api } from '../api';
import { useApi } from '../hooks';
import { Card, ErrorBox, Loading } from '../components/all';
import { dt } from '../format';

type Level = 'Info' | 'Warning' | 'Critical';
interface Action { type: string; to?: string | null; url?: string | null; assignee?: string | null }
interface Playbook { id: string; name: string; enabled: boolean; description?: string | null; ruleIds?: string[] | null; minLevel: Level; actions: Action[] }
interface Run { id: number; ts: string; playbookId: string; playbookName: string; alertId?: number | null; result: string }
interface Rule { id: string; name: string; level: Level; enabled: boolean }
interface Ai { enabled: boolean; apiKey?: string | null; model: string; includeLogs: boolean }

const ACTIONS: Record<string, string> = {
  incident: 'Vaka aç (aynı kaynakta açık vaka varsa ona ekle)',
  email: 'E-posta gönder',
  telegram: 'Telegram mesajı gönder',
  webhook: 'Webhook çağır (Teams, Slack, kendi sisteminiz)',
  sms: 'SMS gönder',
  whatsapp: 'WhatsApp mesajı gönder',
  ai: 'Yapay zekâ incelemesini vakaya not olarak ekle',
};
const LEVEL_LABEL: Record<Level, string> = { Info: 'Bilgi', Warning: 'Uyarı', Critical: 'Kritik' };

export function Playbooks({ isAdmin }: { isAdmin: boolean }) {
  const { data, error, reload } = useApi<{ playbooks: Playbook[]; runs: Run[] }>('/api/playbooks', 30_000);
  const rules = useApi<Rule[]>('/api/alert-rules');
  const [list, setList] = useState<Playbook[] | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (data) setList(data.playbooks); }, [data]);
  if (error) return <ErrorBox error={error} />;
  if (!list || !rules.data || !data) return <Loading />;

  const upd = (i: number, p: Partial<Playbook>) => setList(list.map((x, n) => (n === i ? { ...x, ...p } : x)));
  const save = async () => {
    setBusy(true); setMsg(null);
    try { setList(await api.put<Playbook[]>('/api/playbooks', list)); setMsg('Kaydedildi.'); reload(); }
    catch (e) { setMsg(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
  };
  const test = async (id: string) => {
    setMsg(null);
    try { const r = await api.post<{ result: string }>(`/api/playbooks/${id}/test`); setMsg('Test sonucu: ' + r.result); reload(); }
    catch (e) { setMsg(e instanceof Error ? e.message : String(e)); }
  };

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Otomasyon</h2>
          <p className="muted">Bir uyarı oluştuğunda otomatik çalışan eylemler: vaka açma, belirli kişilere e-posta, Telegram, webhook. FortiGate'e hiçbir eylem uygulanmaz (salt okunur ilke).</p>
        </div>
        {isAdmin && <div style={{ display: 'flex', gap: 8 }}>
          <button className="btn ghost" type="button" onClick={() => setList([...list, { id: '', name: 'Yeni otomasyon', enabled: true, minLevel: 'Critical', ruleIds: null, actions: [{ type: 'email' }] }])}>+ Otomasyon ekle</button>
          <button className="btn primary" disabled={busy} type="button" onClick={save}>Kaydet</button>
        </div>}
      </div>
      {msg && <div className={msg.includes('hata') || msg.includes('olmalı') ? 'error' : 'muted'} style={{ marginBottom: 10 }}>{msg}</div>}
      {list.map((p, i) => (
        <Card key={p.id || i} title={
          <label className="check"><input type="checkbox" checked={p.enabled} disabled={!isAdmin} onChange={(e) => upd(i, { enabled: e.target.checked })} />
            <input className="inline-title" value={p.name} disabled={!isAdmin} onChange={(e) => upd(i, { name: e.target.value })} /></label>
        } actions={isAdmin && <div style={{ display: 'flex', gap: 8 }}>
          {p.id && <button className="btn ghost small" type="button" onClick={() => test(p.id)}>Test et</button>}
          <button className="btn ghost small" type="button" onClick={() => { if (confirm(`'${p.name}' silinsin mi?`)) setList(list.filter((_, n) => n !== i)); }}>Sil</button>
        </div>}>
          {p.description && <p className="muted small">{p.description}</p>}
          <div className="grid2">
            <div>
              <h4 className="sub">Ne zaman?</h4>
              <div className="seg small-seg">
                <button type="button" className={!p.ruleIds ? 'on' : ''} disabled={!isAdmin} onClick={() => upd(i, { ruleIds: null })}>Seviyeye göre</button>
                <button type="button" className={p.ruleIds ? 'on' : ''} disabled={!isAdmin} onClick={() => upd(i, { ruleIds: p.ruleIds ?? [] })}>Seçtiğim uyarılarda</button>
              </div>
              {!p.ruleIds ? (
                <label className="lvl-row" style={{ marginTop: 8 }}>Şu seviye ve üstü:
                  <select value={p.minLevel} disabled={!isAdmin} onChange={(e) => upd(i, { minLevel: e.target.value as Level })}>
                    {Object.entries(LEVEL_LABEL).map(([k, l]) => <option key={k} value={k}>{l} ve üstü</option>)}
                  </select>
                </label>
              ) : (
                <div className="chooser compact pb-rules">
                  {rules.data!.map((r) => (
                    <label key={r.id} className={`check chooser-item${r.enabled ? '' : ' off'}`}>
                      <input type="checkbox" disabled={!isAdmin} checked={p.ruleIds!.includes(r.id)}
                        onChange={(e) => upd(i, { ruleIds: e.target.checked ? [...p.ruleIds!, r.id] : p.ruleIds!.filter((x) => x !== r.id) })} />
                      <span>{r.name}</span><span className={`lvl lvl-${r.level}`}>{LEVEL_LABEL[r.level]}</span>
                    </label>
                  ))}
                </div>
              )}
            </div>
            <div>
              <h4 className="sub">Ne yapılsın?</h4>
              {p.actions.map((a, k) => (
                <div key={k} className="action-row">
                  <select value={a.type} disabled={!isAdmin} onChange={(e) => upd(i, { actions: p.actions.map((x, n) => (n === k ? { ...x, type: e.target.value } : x)) })}>
                    {Object.entries(ACTIONS).map(([t, l]) => <option key={t} value={t}>{l}</option>)}
                  </select>
                  {a.type === 'email' && <input placeholder="Alıcılar (boşsa bildirim ayarlarındaki)" value={a.to ?? ''} disabled={!isAdmin}
                    onChange={(e) => upd(i, { actions: p.actions.map((x, n) => (n === k ? { ...x, to: e.target.value } : x)) })} />}
                  {(a.type === 'sms' || a.type === 'whatsapp') && <input placeholder="Telefonlar (boşsa bildirim ayarlarındaki)" value={a.to ?? ''} disabled={!isAdmin}
                    onChange={(e) => upd(i, { actions: p.actions.map((x, n) => (n === k ? { ...x, to: e.target.value } : x)) })} />}
                  {a.type === 'webhook' && <input placeholder="https://..." value={a.url ?? ''} disabled={!isAdmin}
                    onChange={(e) => upd(i, { actions: p.actions.map((x, n) => (n === k ? { ...x, url: e.target.value } : x)) })} />}
                  {a.type === 'incident' && <input placeholder="Atanacak kişi (isteğe bağlı)" value={a.assignee ?? ''} disabled={!isAdmin}
                    onChange={(e) => upd(i, { actions: p.actions.map((x, n) => (n === k ? { ...x, assignee: e.target.value } : x)) })} />}
                  {isAdmin && <a className="muted" onClick={() => upd(i, { actions: p.actions.filter((_, n) => n !== k) })}>✕</a>}
                </div>
              ))}
              {isAdmin && <button className="btn ghost small" type="button" onClick={() => upd(i, { actions: [...p.actions, { type: 'email' }] })}>+ Eylem</button>}
            </div>
          </div>
        </Card>
      ))}
      <Card title="Son çalışmalar">
        {data.runs.length === 0 ? <p className="muted">Henüz çalışma yok.</p> : (
          <table className="logs compact"><thead><tr><th>Zaman</th><th>Otomasyon</th><th>Uyarı</th><th>Sonuç</th></tr></thead>
            <tbody>{data.runs.map((r) => <tr key={r.id}><td className="small">{dt(r.ts)}</td><td>{r.playbookName}</td><td>{r.alertId ?? '—'}</td><td className="small wrap">{r.result}</td></tr>)}</tbody></table>
        )}
      </Card>
      <Escalation isAdmin={isAdmin} />
      {isAdmin && <AiSettings />}
    </>
  );
}

function AiSettings() {
  const { data, error } = useApi<Ai>('/api/ai');
  const [s, setS] = useState<Ai | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (data) setS(data); }, [data]);
  if (error) return <ErrorBox error={error} />;
  if (!s) return null;
  const save = async (andTest: boolean) => {
    setBusy(true); setMsg(null);
    try {
      setS(await api.put<Ai>('/api/ai', s));
      if (andTest) { const r = await api.post<{ text: string }>('/api/ai/test'); setMsg('Yanıt: ' + r.text); } else setMsg('Kaydedildi.');
    } catch (e) { setMsg(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
  };
  return (
    <Card title={<label className="check"><input type="checkbox" checked={s.enabled} onChange={(e) => setS({ ...s, enabled: e.target.checked })} /> Yapay zekâ asistanı (isteğe bağlı)</label>}>
      <div className="grid2">
        <div className="form">
          <label>Anthropic API anahtarı<input type="password" value={s.apiKey ?? ''} onChange={(e) => setS({ ...s, apiKey: e.target.value })} autoComplete="off" placeholder="sk-ant-..." /></label>
          <label>Model<input value={s.model} onChange={(e) => setS({ ...s, model: e.target.value })} /></label>
          <label className="check"><input type="checkbox" checked={s.includeLogs} onChange={(e) => setS({ ...s, includeLogs: e.target.checked })} /> İlgili kaynağın son loglarını da gönder (daha isabetli yorum)</label>
          <div style={{ display: 'flex', gap: 8 }}>
            <button className="btn primary" disabled={busy} onClick={() => save(false)} type="button">Kaydet</button>
            <button className="btn ghost" disabled={busy} onClick={() => save(true)} type="button">Kaydet ve test et</button>
          </div>
          {msg && <div className={msg.startsWith('Yanıt') || msg === 'Kaydedildi.' ? 'muted' : 'error'}>{msg}</div>}
        </div>
        <div className="muted small">
          <p>Açıkken uyarıların ve vakaların yanındaki "YZ" düğmesi, olayı Türkçe açıklar: ne oldu, ne kadar ciddi, FortiGate'te ne yapılmalı, yanlış alarm olabilir mi.</p>
          <p><b>Gizlilik:</b> açıklama istendiğinde uyarı metni{ s.includeLogs ? ', ilgili IP/kullanıcı adlarını içeren son loglar' : ''} Anthropic'e gönderilir. Kapalıyken hiçbir veri dışarı çıkmaz. Anahtar Xenon'da şifreli saklanır.</p>
          <p>Otomasyonda "Yapay zekâ incelemesini vakaya not olarak ekle" eylemiyle ciddi olaylar otomatik incelenebilir.</p>
        </div>
      </div>
    </Card>
  );
}

interface EscLevel { afterMinutes: number; condition: 'ack' | 'resolve'; minSeverity: Level; email?: string | null; phones?: string | null; telegram: boolean; whatsApp: boolean; whatsAppTo?: string | null }
interface EscSettings { enabled: boolean; levels: EscLevel[]; autoAckAlerts: boolean; autoResolveIncidents: boolean; enabledSince?: string | null }

function Escalation({ isAdmin }: { isAdmin: boolean }) {
  const { data, error } = useApi<EscSettings>('/api/noc/escalation');
  const [s, setS] = useState<EscSettings | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  useEffect(() => { if (data) setS(data); }, [data]);
  if (error) return <ErrorBox error={error} />;
  if (!s) return null;
  const upd = (i: number, l: Partial<EscLevel>) => setS({ ...s, levels: s.levels.map((x, n) => (n === i ? { ...x, ...l } : x)) });
  const save = async () => {
    setMsg(null);
    try { setS(await api.put<EscSettings>('/api/noc/escalation', s)); setMsg('Kaydedildi.'); }
    catch (e) { setMsg(e instanceof Error ? e.message : String(e)); }
  };
  return (
    <Card title="Eskalasyon ve otomatik kapatma" actions={isAdmin && <button className="btn primary small" type="button" onClick={save}>Kaydet</button>}>
      <div className="form">
        <label className="check"><input type="checkbox" checked={s.autoResolveIncidents} disabled={!isAdmin} onChange={(e) => setS({ ...s, autoResolveIncidents: e.target.checked })} />
          Arıza düzelince (VPN/WAN tekrar açık, FortiGate'e yeniden ulaşıldı, izlenen cihaz tekrar yanıt veriyor) ilgili açık vakayı otomatik "çözüldü" yap</label>
        <label className="check"><input type="checkbox" checked={s.autoAckAlerts} disabled={!isAdmin} onChange={(e) => setS({ ...s, autoAckAlerts: e.target.checked })} />
          Arıza düzelince ilgili açık uyarıları otomatik onayla</label>
        <div className="subpanel">
          <label className="check"><input type="checkbox" checked={s.enabled} disabled={!isAdmin} onChange={(e) => setS({ ...s, enabled: e.target.checked })} />
            <b>Eskalasyonu aç:</b>&nbsp;vaka belirlenen sürede ele alınmazsa veya çözülmezse bir üst kişiye haber ver</label>
          <p className="muted small">Süreler vakanın açılışından itibaren sayılır. "Ele alınmadı": vaka hâlâ "Açık" durumda ve kimseye atanmamış. Yalnızca eskalasyon açıldıktan sonra açılan vakalar için çalışır.</p>
          {s.levels.map((l, i) => (
            <div key={i} className="esc-level">
              <div className="esc-head"><b>Seviye {i + 1}</b>
                {isAdmin && <a className="muted" onClick={() => setS({ ...s, levels: s.levels.filter((_, n) => n !== i) })}>✕ kaldır</a>}</div>
              <div className="esc-grid">
                <label>Süre (dk)<input type="number" min={1} value={l.afterMinutes} disabled={!isAdmin} onChange={(e) => upd(i, { afterMinutes: Number(e.target.value) || 1 })} /></label>
                <label>Koşul<select value={l.condition} disabled={!isAdmin} onChange={(e) => upd(i, { condition: e.target.value as EscLevel['condition'] })}>
                  <option value="ack">Hâlâ kimse ele almadıysa</option><option value="resolve">Hâlâ çözülmediyse</option></select></label>
                <label>En düşük önem<select value={l.minSeverity} disabled={!isAdmin} onChange={(e) => upd(i, { minSeverity: e.target.value as Level })}>
                  {(['Info', 'Warning', 'Critical'] as Level[]).map((v) => <option key={v} value={v}>{LEVEL_LABEL[v]}</option>)}</select></label>
                <label>E-posta<input value={l.email ?? ''} disabled={!isAdmin} placeholder="mudur@firma.com.tr" onChange={(e) => upd(i, { email: e.target.value })} /></label>
                <label>SMS (telefonlar)<input value={l.phones ?? ''} disabled={!isAdmin} placeholder="905321234567" onChange={(e) => upd(i, { phones: e.target.value })} /></label>
                <label>WhatsApp<input value={l.whatsAppTo ?? ''} disabled={!isAdmin || !l.whatsApp} placeholder="boşsa ayarlardaki" onChange={(e) => upd(i, { whatsAppTo: e.target.value })} /></label>
              </div>
              <div style={{ display: 'flex', gap: 16 }}>
                <label className="check"><input type="checkbox" checked={l.telegram} disabled={!isAdmin} onChange={(e) => upd(i, { telegram: e.target.checked })} /> Telegram</label>
                <label className="check"><input type="checkbox" checked={l.whatsApp} disabled={!isAdmin} onChange={(e) => upd(i, { whatsApp: e.target.checked })} /> WhatsApp</label>
              </div>
            </div>
          ))}
          {isAdmin && s.levels.length < 5 && <button className="btn ghost small" type="button"
            onClick={() => setS({ ...s, levels: [...s.levels, { afterMinutes: (s.levels[s.levels.length - 1]?.afterMinutes ?? 0) + 60, condition: 'resolve', minSeverity: 'Critical', telegram: false, whatsApp: false }] })}>+ Seviye</button>}
        </div>
        {msg && <span className={msg === 'Kaydedildi.' ? 'muted' : 'danger-text'}>{msg}</span>}
      </div>
    </Card>
  );
}
