import { useEffect, useState } from 'react';
import { api } from '../api';
import { useApi } from '../hooks';
import { Card, Empty, ErrorBox, Loading } from '../components/all';
import { dt, num, KIND_LABELS } from '../format';
import type { Me } from '../api';

type Level = 'Info' | 'Warning' | 'Critical';

interface AlertRow {
  id: number; ts: string; ruleId: string; ruleName: string; level: Level; key?: string; count: number;
  firstSeen?: string; lastSeen?: string; country?: string; message: string; acknowledged: boolean; ackBy?: string; notifyResult?: string;
}

interface Rule {
  id: string; name: string; description?: string; enabled: boolean; builtIn: boolean; type: 'EventThreshold' | 'DeviceSilent';
  level: Level; kinds: string[]; severities?: string[] | null; groupBy: string; threshold: number; windowMinutes: number;
  cooldownMinutes: number; silentMinutes: number;
}

interface Channel { enabled: boolean; minLevel: Level; rules?: string[] | null }
interface NotifySettings {
  telegram: Channel & { botToken?: string; chatId?: string };
  email: Channel & { host?: string; port: number; useTls: boolean; ssl?: boolean; username?: string; password?: string; from?: string; to?: string };
  webhook: Channel & { url?: string };
  panelUrl?: string;
}

const LEVEL_LABEL: Record<Level, string> = { Info: 'Bilgi', Warning: 'Uyarı', Critical: 'Kritik' };
const GROUP_LABEL: Record<string, string> = { srcip: 'Kaynak IP', user: 'Kullanıcı', attack: 'Saldırı', device: 'Cihaz', none: '— (toplam)' };

export function Alerts({ me }: { me: Me }) {
  const [tab, setTab] = useState<'list' | 'rules' | 'notify'>('list');
  const isAdmin = me.role === 'admin';
  return (
    <>
      <div className="page-head">
        <div>
          <h2>Alarmlar</h2>
          <p className="muted">Kurallara göre tetiklenen alarmlar ve bildirim ayarları.</p>
        </div>
        <div className="seg">
          <button className={tab === 'list' ? 'on' : ''} onClick={() => setTab('list')} type="button">Alarmlar</button>
          <button className={tab === 'rules' ? 'on' : ''} onClick={() => setTab('rules')} type="button">Kurallar</button>
          {isAdmin && <button className={tab === 'notify' ? 'on' : ''} onClick={() => setTab('notify')} type="button">Bildirimler</button>}
        </div>
      </div>
      {tab === 'list' && <AlertList />}
      {tab === 'rules' && <Rules isAdmin={isAdmin} />}
      {tab === 'notify' && isAdmin && <Notify />}
    </>
  );
}

function AlertList() {
  const [onlyOpen, setOnlyOpen] = useState(false);
  const { data, error, reload } = useApi<{ unacknowledged: number; rows: AlertRow[] }>(`/api/alerts?limit=300&open=${onlyOpen}`, 15_000);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const ack = async (id?: number) => {
    await api.post(id ? `/api/alerts/${id}/ack` : '/api/alerts/ack-all');
    reload();
  };
  return (
    <Card
      title={<>Alarmlar <span className="muted small">({num(data.unacknowledged)} onaylanmamış)</span></>}
      actions={<div style={{ display: 'flex', gap: 8 }}>
        <label className="check"><input type="checkbox" checked={onlyOpen} onChange={(e) => setOnlyOpen(e.target.checked)} /> Sadece onaylanmamışlar</label>
        {data.unacknowledged > 0 && <button className="btn ghost" onClick={() => ack()} type="button">Tümünü onayla</button>}
      </div>}
    >
      {data.rows.length === 0 ? <Empty text="Henüz alarm yok." /> : (
        <div className="table-wrap">
          <table className="logs alerts">
            <thead><tr><th>Zaman</th><th>Seviye</th><th>Kural</th><th>Anahtar</th><th>Sayı</th><th>Mesaj</th><th>Bildirim</th><th></th></tr></thead>
            <tbody>
              {data.rows.map((a) => (
                <tr key={a.id} className={a.acknowledged ? 'acked' : ''}>
                  <td>{dt(a.ts)}</td>
                  <td><span className={`pill lvl-${a.level}`}>{LEVEL_LABEL[a.level]}</span></td>
                  <td>{a.ruleName}</td>
                  <td className="mono">{a.key ?? '—'}{a.country ? <span className="muted"> ({a.country})</span> : null}</td>
                  <td>{a.count || '—'}</td>
                  <td className="wrap">{a.message}</td>
                  <td className="small muted">{a.notifyResult ?? '—'}</td>
                  <td>{a.acknowledged ? <span className="muted small">✓ {a.ackBy}</span> : <button className="btn ghost small" onClick={() => ack(a.id)} type="button">Onayla</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

function Rules({ isAdmin }: { isAdmin: boolean }) {
  const { data, error } = useApi<Rule[]>('/api/alert-rules');
  const [rules, setRules] = useState<Rule[] | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (data) setRules(data); }, [data]);
  if (error) return <ErrorBox error={error} />;
  if (!rules) return <Loading />;

  const update = (i: number, patch: Partial<Rule>) => setRules(rules.map((r, n) => (n === i ? { ...r, ...patch } : r)));
  const save = async (reset = false) => {
    setBusy(true); setMsg(null);
    try {
      const saved = reset ? await api.post<Rule[]>('/api/alert-rules/reset') : await apiPut<Rule[]>('/api/alert-rules', rules);
      setRules(saved);
      setMsg('Kaydedildi.');
    } catch (e) {
      setMsg(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title="Alarm kuralları" actions={isAdmin && <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
      {msg && <span className="muted small">{msg}</span>}
      <button className="btn ghost" disabled={busy} onClick={() => { if (confirm('Tüm kurallar varsayılana dönsün mü?')) save(true); }} type="button">Varsayılana dön</button>
      <button className="btn primary" disabled={busy} onClick={() => save()} type="button">Kaydet</button>
    </div>}>
      <div className="table-wrap">
        <table className="logs rules">
          <thead><tr><th>Aktif</th><th>Kural</th><th>Seviye</th><th>Koşul</th><th>Eşik</th><th>Pencere (dk)</th><th>Gruplama</th><th>Tekrar bildirim (dk)</th></tr></thead>
          <tbody>
            {rules.map((r, i) => (
              <tr key={r.id}>
                <td><input type="checkbox" checked={r.enabled} disabled={!isAdmin} onChange={(e) => update(i, { enabled: e.target.checked })} /></td>
                <td className="wrap"><b>{r.name}</b>{r.description && <div className="muted small">{r.description}</div>}</td>
                <td>
                  <select value={r.level} disabled={!isAdmin} onChange={(e) => update(i, { level: e.target.value as Level })}>
                    {Object.entries(LEVEL_LABEL).map(([k, l]) => <option key={k} value={k}>{l}</option>)}
                  </select>
                </td>
                <td className="small wrap">
                  {r.type === 'DeviceSilent' ? 'Cihazdan log gelmemesi' : r.kinds.map((k) => KIND_LABELS[k] ?? k).join(', ')}
                  {r.severities?.length ? <div className="muted">Şiddet: {r.severities.join(', ')}</div> : null}
                </td>
                {r.type === 'DeviceSilent' ? (
                  <>
                    <td colSpan={2}><NumInput value={r.silentMinutes} disabled={!isAdmin} onChange={(v) => update(i, { silentMinutes: v })} suffix="dk sessizlik" /></td>
                    <td>Cihaz</td>
                  </>
                ) : (
                  <>
                    <td><NumInput value={r.threshold} disabled={!isAdmin} onChange={(v) => update(i, { threshold: v })} /></td>
                    <td><NumInput value={r.windowMinutes} disabled={!isAdmin} onChange={(v) => update(i, { windowMinutes: v })} /></td>
                    <td>
                      <select value={r.groupBy} disabled={!isAdmin} onChange={(e) => update(i, { groupBy: e.target.value })}>
                        {Object.entries(GROUP_LABEL).map(([k, l]) => <option key={k} value={k}>{l}</option>)}
                      </select>
                    </td>
                  </>
                )}
                <td><NumInput value={r.cooldownMinutes} disabled={!isAdmin} onChange={(v) => update(i, { cooldownMinutes: v })} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="muted small">Örnek: "Eşik 5, pencere 10, gruplama Kaynak IP" → aynı IP'den 10 dakika içinde 5 olay olursa alarm üretilir. "Tekrar bildirim" süresi boyunca aynı IP için yeni alarm gönderilmez.</p>
    </Card>
  );
}

function NumInput({ value, onChange, disabled, suffix }: { value: number; onChange: (v: number) => void; disabled?: boolean; suffix?: string }) {
  return (
    <span style={{ display: 'inline-flex', gap: 6, alignItems: 'center' }}>
      <input type="number" min={0} value={value} disabled={disabled} style={{ width: 80 }} onChange={(e) => onChange(Math.max(0, Number(e.target.value) || 0))} />
      {suffix && <span className="muted small">{suffix}</span>}
    </span>
  );
}

function Notify() {
  const { data, error } = useApi<NotifySettings>('/api/notifications');
  const rules = useApi<Rule[]>('/api/alert-rules');
  const [s, setS] = useState<NotifySettings | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (data) setS(data); }, [data]);
  if (error) return <ErrorBox error={error} />;
  if (!s || !rules.data) return <Loading />;

  const save = async () => {
    setBusy(true); setMsg(null);
    try { setS(await apiPut<NotifySettings>('/api/notifications', s)); setMsg('Kaydedildi.'); }
    catch (e) { setMsg(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
  };
  const test = async () => {
    setBusy(true); setMsg(null);
    try { await apiPut('/api/notifications', s); const r = await api.post<{ result: string }>('/api/notifications/test'); setMsg('Test sonucu: ' + r.result); }
    catch (e) { setMsg(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
  };
  const email = s.email;
  const setEmail = (e: Partial<NotifySettings['email']>) => setS({ ...s, email: { ...s.email, ...e } });
  const security = email.ssl ? 'ssl' : email.useTls ? 'starttls' : 'none';

  return (
    <>
      <Card title={<label className="check"><input type="checkbox" checked={email.enabled} onChange={(e) => setEmail({ enabled: e.target.checked })} /> E-posta bildirimi</label>}>
        <div className="grid2">
          <div className="form">
            <h4 className="sub">SMTP sunucusu</h4>
            <div className="row2">
              <label>Sunucu<input value={email.host ?? ''} onChange={(e) => setEmail({ host: e.target.value })} placeholder="smtp.firma.com.tr" /></label>
              <label>Port<input type="number" value={email.port} onChange={(e) => setEmail({ port: Number(e.target.value) || 587 })} /></label>
            </div>
            <label>Güvenlik
              <select value={security} onChange={(e) => {
                const v = e.target.value;
                setEmail({ ssl: v === 'ssl', useTls: v === 'starttls', port: v === 'ssl' ? 465 : v === 'starttls' ? 587 : 25 });
              }}>
                <option value="starttls">STARTTLS (genelde 587) — Office 365, Gmail</option>
                <option value="ssl">SSL/TLS (genelde 465) — cPanel, Yandex</option>
                <option value="none">Şifresiz (yalnızca iç ağ sunucusu, 25)</option>
              </select>
            </label>
            <div className="row2">
              <label>Kullanıcı adı<input value={email.username ?? ''} onChange={(e) => setEmail({ username: e.target.value })} autoComplete="off" /></label>
              <label>Şifre<input type="password" value={email.password ?? ''} onChange={(e) => setEmail({ password: e.target.value })} autoComplete="new-password" /></label>
            </div>
            <label>Gönderen adresi<input value={email.from ?? ''} onChange={(e) => setEmail({ from: e.target.value })} placeholder="xenon@firma.com.tr" /></label>
            <label>Alıcılar (virgülle ayırın)<input value={email.to ?? ''} onChange={(e) => setEmail({ to: e.target.value })} placeholder="bt@firma.com.tr, ugur@firma.com.tr" /></label>
            <p className="muted small">Şifre Xenon'da şifreli saklanır. Gmail/Office 365'te normal şifre yerine "uygulama şifresi" gerekebilir.</p>
          </div>
          <div>
            <h4 className="sub">Hangi durumlarda e-posta gönderilsin?</h4>
            <RuleChooser rules={rules.data} ch={email} onChange={(c) => setEmail(c)} />
          </div>
        </div>
      </Card>

      <div className="grid2">
        <Card title={<label className="check"><input type="checkbox" checked={s.telegram.enabled} onChange={(e) => setS({ ...s, telegram: { ...s.telegram, enabled: e.target.checked } })} /> Telegram</label>}>
          <div className="form">
            <label>Bot token<input type="password" value={s.telegram.botToken ?? ''} onChange={(e) => setS({ ...s, telegram: { ...s.telegram, botToken: e.target.value } })} placeholder="123456:ABC-DEF..." autoComplete="off" /></label>
            <label>Chat ID<input value={s.telegram.chatId ?? ''} onChange={(e) => setS({ ...s, telegram: { ...s.telegram, chatId: e.target.value } })} placeholder="ör. 123456789 veya -100..." /></label>
            <p className="muted small">Telegram'da @BotFather ile bot oluşturun, token'ı buraya yazın. Bota bir mesaj atın; chat ID'yi @userinfobot ile öğrenebilirsiniz.</p>
            <RuleChooser rules={rules.data} ch={s.telegram} onChange={(c) => setS({ ...s, telegram: { ...s.telegram, ...c } })} compact />
          </div>
        </Card>
        <Card title={<label className="check"><input type="checkbox" checked={s.webhook.enabled} onChange={(e) => setS({ ...s, webhook: { ...s.webhook, enabled: e.target.checked } })} /> Webhook</label>}>
          <div className="form">
            <label>URL<input value={s.webhook.url ?? ''} onChange={(e) => setS({ ...s, webhook: { ...s.webhook, url: e.target.value } })} placeholder="https://..." /></label>
            <p className="muted small">JSON POST gönderilir: <code>{'{ text, alert }'}</code>. "text" alanı Slack, Teams ve Mattermost gelen webhook'larıyla uyumludur.</p>
            <RuleChooser rules={rules.data} ch={s.webhook} onChange={(c) => setS({ ...s, webhook: { ...s.webhook, ...c } })} compact />
          </div>
        </Card>
      </div>
      <Card>
        <div className="form" style={{ maxWidth: 560 }}>
          <label>Panel adresi (bildirimlere "Panelde aç" bağlantısı eklenir, isteğe bağlı)<input value={s.panelUrl ?? ''} onChange={(e) => setS({ ...s, panelUrl: e.target.value })} placeholder="https://192.168.100.55:8443" /></label>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginTop: 12, flexWrap: 'wrap' }}>
          <button className="btn primary" disabled={busy} onClick={save} type="button">Kaydet</button>
          <button className="btn ghost" disabled={busy} onClick={test} type="button">Kaydet ve test bildirimi gönder</button>
          {msg && <span className={msg.includes('hata') ? 'danger-text' : 'muted'}>{msg}</span>}
        </div>
      </Card>
    </>
  );
}

/** Uyarı grupları: kural kimliğine göre. Listede olmayan (özel) kurallar "Diğer" grubuna düşer. */
const RULE_GROUPS: { title: string; ids: string[] }[] = [
  { title: 'Saldırı ve güvenlik', ids: ['ips-critical', 'virus', 'admin-bruteforce', 'vpn-bruteforce', 'port-scan'] },
  { title: 'VPN', ids: ['fg-vpn-down', 'fg-vpn-up'] },
  { title: 'İnternet / bağlantı', ids: ['fg-wan-down', 'fg-wan-up', 'fg-unreachable', 'fg-reachable', 'device-silent'] },
  { title: 'Cihaz sağlığı', ids: ['fg-cpu', 'fg-mem', 'fg-sessions', 'fg-ha-change'] },
  { title: 'Yönetim', ids: ['admin-login', 'config-change'] },
];

function RuleChooser({ rules, ch, onChange, compact }: { rules: Rule[]; ch: Channel; onChange: (c: Partial<Channel>) => void; compact?: boolean }) {
  const byRule = ch.rules != null;
  const sel = new Set(ch.rules ?? []);
  const known = new Set(RULE_GROUPS.flatMap((g) => g.ids));
  const groups = [...RULE_GROUPS.map((g) => ({ title: g.title, items: g.ids.map((id) => rules.find((r) => r.id === id)).filter(Boolean) as Rule[] })),
    { title: 'Diğer (özel kurallar)', items: rules.filter((r) => !known.has(r.id)) }].filter((g) => g.items.length > 0);
  const set = (ids: string[]) => onChange({ rules: ids });
  const toggle = (id: string) => { const n = new Set(sel); if (n.has(id)) n.delete(id); else n.add(id); set([...n]); };

  return (
    <div className="rule-chooser">
      <div className="seg small-seg">
        <button type="button" className={!byRule ? 'on' : ''} onClick={() => onChange({ rules: null })}>Seviyeye göre</button>
        <button type="button" className={byRule ? 'on' : ''} onClick={() => set(byRule ? [...sel] : rules.filter((r) => r.level === 'Critical').map((r) => r.id))}>Seçtiğim uyarılarda</button>
      </div>
      {!byRule ? (
        <label className="lvl-row">Şu seviye ve üstü:
          <select value={ch.minLevel} onChange={(e) => onChange({ minLevel: e.target.value as Level })}>
            {Object.entries(LEVEL_LABEL).map(([k, l]) => <option key={k} value={k}>{l} ve üstü</option>)}
          </select>
        </label>
      ) : (
        <>
          <div className="chooser-tools small">
            <a onClick={() => set(rules.map((r) => r.id))}>Hepsi</a> · <a onClick={() => set([])}>Hiçbiri</a> · <a onClick={() => set(rules.filter((r) => r.level === 'Critical').map((r) => r.id))}>Yalnız kritikler</a>
            <span className="muted"> — {sel.size} uyarı seçili</span>
          </div>
          <div className={compact ? 'chooser compact' : 'chooser'}>
            {groups.map((g) => (
              <div key={g.title} className="chooser-group">
                <div className="chooser-title">{g.title}</div>
                {g.items.map((r) => (
                  <label key={r.id} className={`check chooser-item${r.enabled ? '' : ' off'}`} title={r.description}>
                    <input type="checkbox" checked={sel.has(r.id)} onChange={() => toggle(r.id)} />
                    <span>{r.name}</span>
                    <span className={`lvl lvl-${r.level}`}>{LEVEL_LABEL[r.level]}</span>
                    {!r.enabled && <span className="muted small">(kural kapalı — Kurallar sekmesinden açın)</span>}
                  </label>
                ))}
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  );
}

async function apiPut<T>(url: string, body: unknown): Promise<T> {
  const res = await fetch(url, {
    method: 'PUT', credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-Xenon-Request': '1' },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    let m = `${res.status}`;
    try { const p = await res.json(); m = p.detail || p.title || m; } catch { /* yok */ }
    throw new Error(m);
  }
  return (await res.json()) as T;
}
