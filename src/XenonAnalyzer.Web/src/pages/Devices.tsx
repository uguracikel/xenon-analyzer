import { useState } from 'react';
import { api } from '../api';
import { useApi } from '../hooks';
import { Card, Empty, ErrorBox, Loading } from '../components/all';
import { ago, dt, num } from '../format';

interface Check { id: string; name: string; status: 'ok' | 'warn' | 'fail' | 'skip'; message: string }
interface DeviceRow {
  id: number; name: string; host: string; port: number; syslogSource?: string; apiUser?: string; vdom?: string; hasToken: boolean;
  certMode: 'NotConfigured' | 'System' | 'Pinned' | 'CustomCa'; certSha256?: string; hasCa: boolean; allowNameMismatch: boolean;
  serial?: string; model?: string; version?: string; hostname?: string; lastCheck?: string; lastOk?: string; lastStatus?: string;
  monitorEnabled: boolean; pollSeconds: number; notReady?: string | null; checks?: Check[] | null; online?: boolean | null;
  xenonIp?: string; logs?: { count: number; lastSeen: string } | null;
}
interface CertInfo { subject: string; issuer: string; notBefore: string; notAfter: string; sha256: string; selfSigned: boolean }
interface CertResp { ok: boolean; message?: string; info?: CertInfo; trustedBySystem?: boolean; systemErrors?: string; currentMode?: string }

const emptyForm = { name: '', host: '', port: '443', apiUser: 'xenon-api', apiToken: '', vdom: '', syslogSource: '', pollSeconds: '60', monitorEnabled: true };
const MODE: Record<string, string> = { NotConfigured: 'Onaylanmadı', System: 'Sistem güven deposu', Pinned: 'Onaylı parmak izi', CustomCa: 'Yüklenen CA' };
const ICON: Record<string, string> = { ok: '✅', warn: '⚠️', fail: '❌', skip: '⏭️' };
const fpFmt = (fp?: string) => (fp ?? '').match(/.{1,2}/g)?.join(':') ?? '';

export function Devices() {
  const { data, error, reload } = useApi<DeviceRow[]>('/api/devices', 15_000);
  const [form, setForm] = useState(emptyForm);
  const [editId, setEditId] = useState<number | null>(null);
  const [formMsg, setFormMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [panel, setPanel] = useState<{ id: number; kind: 'cert' | 'commands' | 'checks' } | null>(null);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;

  const submit = async () => {
    setBusy('form'); setFormMsg(null);
    try {
      const body = { name: form.name, host: form.host, port: Number(form.port) || 443, apiUser: form.apiUser || null, apiToken: form.apiToken || null,
        vdom: form.vdom || null, syslogSource: form.syslogSource || null, pollSeconds: Number(form.pollSeconds) || 60, monitorEnabled: form.monitorEnabled };
      if (editId) await send('PUT', `/api/devices/${editId}`, body);
      else { const r = await api.post<{ id: number }>('/api/devices', body); setPanel({ id: r.id, kind: 'cert' }); }
      setForm(emptyForm); setEditId(null); reload();
    } catch (e) { setFormMsg(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(null); }
  };

  const test = async (d: DeviceRow) => {
    setBusy('test' + d.id);
    try { await api.post(`/api/devices/${d.id}/test`); setPanel({ id: d.id, kind: 'checks' }); reload(); }
    finally { setBusy(null); }
  };

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Firewall Cihazları</h2>
          <p className="muted">FortiGate bağlantısı <b>salt okunurdur</b>: Xenon yalnızca GET isteği gönderir, FortiGate'te hiçbir ayarı değiştirmez. Syslog ayarını aşağıdaki komutlarla kendiniz yaparsınız.</p>
        </div>
      </div>

      <Card title="Kayıtlı cihazlar">
        {data.length === 0 ? <Empty text="Henüz cihaz yok. Aşağıdan ekleyin." /> : (
          <div className="devices">
            {data.map((d) => {
              const live = d.logs && Date.now() - new Date(d.logs.lastSeen).getTime() < 5 * 60_000;
              const ro = d.checks?.find((c) => c.id === 'readonly');
              return (
                <div className="device" key={d.id}>
                  <div className="device-head">
                    <div>
                      <b>{d.name}</b> <span className="mono muted">{d.host}:{d.port}</span>{d.vdom && <span className="muted small"> · VDOM {d.vdom}</span>}
                      <div className="small muted">
                        {d.model ?? '—'} · {d.version ?? '—'} · seri {d.serial ?? '—'} · API kullanıcısı {d.apiUser ?? '—'}
                        {d.lastOk && <> · son başarılı bağlantı {dt(d.lastOk)}</>}
                      </div>
                    </div>
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', justifyContent: 'flex-end' }}>
                      <span className={`pill ${d.certMode === 'NotConfigured' ? 'bad' : 'good'}`}>Sertifika: {MODE[d.certMode]}</span>
                      <span className={`pill ${d.notReady ? '' : d.online ? 'good' : d.online === false ? 'bad' : ''}`}>API: {d.notReady ? 'hazır değil' : !d.monitorEnabled ? 'izleme kapalı' : d.online ? 'bağlı' : d.online === false ? 'bağlantı yok' : 'bekleniyor'}</span>
                      <span className={`pill ${live ? 'good' : 'bad'}`}>{live ? `Syslog geliyor (${num(d.logs!.count)})` : d.logs ? `Son syslog ${ago(d.logs.lastSeen)}` : 'Syslog gelmiyor'}</span>
                    </div>
                  </div>
                  {d.notReady && <div className="warn-box small">{d.notReady}</div>}
                  {ro?.status === 'fail' && <div className="error small">Salt okunur kuralı ihlali: {ro.message}</div>}
                  {!d.notReady && d.lastStatus && d.lastStatus !== 'ok' && ro?.status !== 'fail' && <div className="error small">Son hata: {d.lastStatus}</div>}
                  <div className="device-actions">
                    <button className="btn primary" disabled={busy === 'test' + d.id} onClick={() => test(d)} type="button">{busy === 'test' + d.id ? 'Test ediliyor…' : 'Bağlantı testlerini çalıştır'}</button>
                    <button className="btn ghost" onClick={() => setPanel(panel?.id === d.id && panel.kind === 'cert' ? null : { id: d.id, kind: 'cert' })} type="button">Sertifika</button>
                    <button className="btn ghost" onClick={() => setPanel(panel?.id === d.id && panel.kind === 'checks' ? null : { id: d.id, kind: 'checks' })} type="button">Son test sonuçları</button>
                    <button className="btn ghost" onClick={() => setPanel(panel?.id === d.id && panel.kind === 'commands' ? null : { id: d.id, kind: 'commands' })} type="button">FortiGate komutları</button>
                    <button className="btn ghost" onClick={() => { setEditId(d.id); setForm({ name: d.name, host: d.host, port: String(d.port), apiUser: d.apiUser ?? '', apiToken: '', vdom: d.vdom ?? '', syslogSource: d.syslogSource ?? '', pollSeconds: String(d.pollSeconds), monitorEnabled: d.monitorEnabled }); }} type="button">Düzenle</button>
                    <button className="btn ghost" onClick={async () => { if (confirm(`${d.name} silinsin mi? (FortiGate'te hiçbir şey değişmez)`)) { await send('DELETE', `/api/devices/${d.id}`); reload(); } }} type="button">Sil</button>
                  </div>
                  {panel?.id === d.id && panel.kind === 'cert' && <CertPanel d={d} onDone={() => { reload(); }} />}
                  {panel?.id === d.id && panel.kind === 'checks' && <ChecksPanel checks={d.checks} lastCheck={d.lastCheck} />}
                  {panel?.id === d.id && panel.kind === 'commands' && <CommandsPanel id={d.id} />}
                </div>
              );
            })}
          </div>
        )}
      </Card>

      <div className="grid2">
        <Card title={editId ? 'Cihazı düzenle' : 'Cihaz ekle'}>
          <form className="form" onSubmit={(e) => { e.preventDefault(); submit(); }}>
            <label>Cihaz adı<input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Merkez FortiGate" required /></label>
            <div className="row2">
              <label>IP adresi<input value={form.host} onChange={(e) => setForm({ ...form, host: e.target.value })} placeholder="192.168.100.200" required /></label>
              <label>Yönetim (HTTPS) portu<input value={form.port} onChange={(e) => setForm({ ...form, port: e.target.value.replace(/\D/g, '') })} /></label>
            </div>
            <div className="row2">
              <label>API kullanıcı adı<input value={form.apiUser} onChange={(e) => setForm({ ...form, apiUser: e.target.value })} placeholder="xenon-api" /></label>
              <label>VDOM (isteğe bağlı)<input value={form.vdom} onChange={(e) => setForm({ ...form, vdom: e.target.value })} placeholder="root" /></label>
            </div>
            <label>API token {editId && <span className="small">(değiştirmeyecekseniz boş bırakın)</span>}<input type="password" value={form.apiToken} onChange={(e) => setForm({ ...form, apiToken: e.target.value })} autoComplete="off" /></label>
            <div className="row2">
              <label>Syslog kaynak IP'si (isteğe bağlı)<input value={form.syslogSource} onChange={(e) => setForm({ ...form, syslogSource: e.target.value })} placeholder="Boşsa cihaz IP'si" /></label>
              <label>Yoklama aralığı (sn)<input value={form.pollSeconds} onChange={(e) => setForm({ ...form, pollSeconds: e.target.value.replace(/\D/g, '') })} /></label>
            </div>
            <label className="check"><input type="checkbox" checked={form.monitorEnabled} onChange={(e) => setForm({ ...form, monitorEnabled: e.target.checked })} /> REST API ile izle (CPU/RAM, WAN/LAN, VPN, oturum, HA)</label>
            {formMsg && <div className="error">{formMsg}</div>}
            <div style={{ display: 'flex', gap: 8 }}>
              <button className="btn primary" disabled={busy === 'form'} type="submit">{editId ? 'Kaydet' : 'Ekle'}</button>
              {editId && <button className="btn ghost" onClick={() => { setEditId(null); setForm(emptyForm); }} type="button">Vazgeç</button>}
            </div>
          </form>
        </Card>
        <Card title="Salt okunur API kullanıcısı nasıl oluşturulur?">
          <ol className="steps">
            <li><b>System → Admin Profiles → Create New</b>: ad <code>xenon-readonly</code>. <b>System, Network, VPN, Log &amp; Report, FortiView: Read</b>; diğer her şey <b>None</b>. Hiçbir satır <b>Read/Write</b> olmamalı.</li>
            <li><b>System → Administrators → Create New → REST API Admin</b>: kullanıcı adı <code>xenon-api</code>, profil <code>xenon-readonly</code>. <b>super_admin kullanmayın.</b></li>
            <li><b>Trusted Hosts</b>: yalnızca Xenon sunucusunun IP'si (ör. <code>{data[0]?.xenonIp ?? '192.168.100.55'}/32</code>).</li>
            <li>Gösterilen anahtarı yukarıdaki forma yapıştırın, ardından <b>Sertifika</b> düğmesiyle FortiGate'in HTTPS sertifikasını inceleyip onaylayın ve testleri çalıştırın.</li>
          </ol>
          <p className="muted small">CLI tercih ederseniz her cihazın "FortiGate komutları" bölümünde hazır komutlar var. API anahtarı Xenon'da şifreli saklanır, yalnızca <code>Authorization: Bearer</code> başlığıyla gönderilir.</p>
        </Card>
      </div>
    </>
  );
}

function CertPanel({ d, onDone }: { d: DeviceRow; onDone: () => void }) {
  const { data, error, reload } = useApi<CertResp>(`/api/devices/${d.id}/certificate`);
  const [mode, setMode] = useState<'Pinned' | 'CustomCa' | 'System'>(d.certMode === 'CustomCa' ? 'CustomCa' : d.certMode === 'System' ? 'System' : 'Pinned');
  const [confirmFp, setConfirmFp] = useState(false);
  const [pem, setPem] = useState('');
  const [mismatch, setMismatch] = useState(d.allowNameMismatch);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  if (!data.ok || !data.info) return <div className="error">{data.message}</div>;
  const i = data.info;

  const save = async () => {
    setMsg(null);
    try {
      await api.post(`/api/devices/${d.id}/certificate`, { mode, sha256: mode === 'Pinned' ? i.sha256 : null, caPem: mode === 'CustomCa' ? pem : null, allowNameMismatch: mismatch });
      setMsg({ ok: true, text: 'Sertifika kararı kaydedildi. Şimdi "Bağlantı testlerini çalıştır" ile doğrulayın.' });
      onDone();
    } catch (e) { setMsg({ ok: false, text: e instanceof Error ? e.message : String(e) }); reload(); }
  };

  return (
    <div className="subpanel">
      <h4>HTTPS sertifikası — {d.host}:{d.port}</h4>
      <p className="muted small">Sertifika <b>güvenilmeden</b> okundu; siz onaylamadan Xenon bu cihaza API isteği göndermez.</p>
      <table className="kv"><tbody>
        <tr><th>Konu</th><td className="mono">{i.subject}</td></tr>
        <tr><th>Veren</th><td className="mono">{i.issuer}{i.selfSigned ? ' (kendinden imzalı)' : ''}</td></tr>
        <tr><th>Geçerlilik</th><td>{dt(i.notBefore)} – {dt(i.notAfter)}</td></tr>
        <tr><th>SHA-256 parmak izi</th><td className="mono small">{fpFmt(i.sha256)}</td></tr>
        <tr><th>Sistem güven deposu</th><td>{data.trustedBySystem ? 'Güvenilir' : `Güvenilmiyor (${data.systemErrors})`}</td></tr>
        <tr><th>Mevcut karar</th><td>{MODE[d.certMode]}{d.certSha256 && d.certSha256 !== i.sha256 ? <span className="danger-text"> — onaylanan parmak izi şu anki sertifikayla EŞLEŞMİYOR</span> : null}</td></tr>
      </tbody></table>
      <div className="seg" style={{ margin: '10px 0' }}>
        <button className={mode === 'Pinned' ? 'on' : ''} onClick={() => setMode('Pinned')} type="button">Parmak izini onayla</button>
        <button className={mode === 'CustomCa' ? 'on' : ''} onClick={() => setMode('CustomCa')} type="button">CA sertifikası yükle</button>
        <button className={mode === 'System' ? 'on' : ''} onClick={() => setMode('System')} type="button" disabled={!data.trustedBySystem}>Sistem güveni</button>
      </div>
      {mode === 'Pinned' && (
        <div className="form">
          <p className="small">Parmak izini bağımsız bir yoldan doğrulayın: FortiGate yönetim sayfasını tarayıcıda açın, adres çubuğundaki kilit/uyarı simgesi → <b>Sertifika</b> → <b>SHA-256</b> değerinin yukarıdakiyle aynı olduğunu kontrol edin.</p>
          <label className="check"><input type="checkbox" checked={confirmFp} onChange={(e) => setConfirmFp(e.target.checked)} /> Parmak izini doğruladım, bu sertifikaya güven</label>
        </div>
      )}
      {mode === 'CustomCa' && (
        <div className="form">
          <label>CA (veya cihaz) sertifikası — PEM<textarea rows={6} value={pem} onChange={(e) => setPem(e.target.value)} placeholder="-----BEGIN CERTIFICATE-----" /></label>
          <label className="check"><input type="checkbox" checked={mismatch} onChange={(e) => setMismatch(e.target.checked)} /> IP ile bağlanıldığı için sertifika adı uyuşmazlığına izin ver</label>
        </div>
      )}
      {mode === 'System' && <p className="small">Sertifika işletim sisteminin güven deposuna göre tam doğrulanır (zincir ve ad).</p>}
      <div style={{ display: 'flex', gap: 8, marginTop: 10, alignItems: 'center' }}>
        <button className="btn primary" disabled={mode === 'Pinned' && !confirmFp} onClick={save} type="button">Kararı kaydet</button>
        {msg && <span className={msg.ok ? '' : 'danger-text'}>{msg.text}</span>}
      </div>
    </div>
  );
}

function ChecksPanel({ checks, lastCheck }: { checks?: Check[] | null; lastCheck?: string }) {
  if (!checks || checks.length === 0) return <div className="subpanel muted">Henüz test çalıştırılmadı.</div>;
  return (
    <div className="subpanel">
      <h4>Bağlantı testleri {lastCheck && <span className="muted small">({dt(lastCheck)})</span>}</h4>
      <table className="logs checks"><tbody>
        {checks.map((c) => <tr key={c.id} className={`chk-${c.status}`}><td style={{ width: 28 }}>{ICON[c.status]}</td><td style={{ width: 260 }}><b>{c.name}</b></td><td className="wrap">{c.message}</td></tr>)}
      </tbody></table>
    </div>
  );
}

function CommandsPanel({ id }: { id: number }) {
  const { data } = useApi<{ syslog: string; readOnlyProfile: string }>(`/api/devices/${id}/commands`);
  if (!data) return <Loading />;
  return (
    <div className="subpanel grid2">
      <div>
        <h4>1) Salt okunur profil ve API kullanıcısı</h4>
        <p className="muted small">FortiGate CLI'da çalıştırın. Son satır anahtarı üretir; çıkan anahtarı Xenon'a girin.</p>
        <pre className="code">{data.readOnlyProfile}</pre>
        <button className="btn ghost small" onClick={() => navigator.clipboard?.writeText(data.readOnlyProfile)} type="button">Kopyala</button>
      </div>
      <div>
        <h4>2) Syslog'u Xenon'a gönder</h4>
        <p className="muted small">Xenon bu ayarı sizin yerinize yapmaz (salt okunur ilke).</p>
        <pre className="code">{data.syslog}</pre>
        <button className="btn ghost small" onClick={() => navigator.clipboard?.writeText(data.syslog)} type="button">Kopyala</button>
      </div>
    </div>
  );
}

async function send(method: string, url: string, body?: unknown) {
  const res = await fetch(url, {
    method, credentials: 'same-origin',
    headers: { 'X-Xenon-Request': '1', ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    let m = `${res.status}`;
    try { const p = await res.json(); m = p.detail || p.title || m; } catch { /* yok */ }
    throw new Error(m);
  }
}
