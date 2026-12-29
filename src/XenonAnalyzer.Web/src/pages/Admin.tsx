import { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import { api, qs, type Me } from '../api';
import { useApi } from '../hooks';
import { Card, Empty, ErrorBox, Loading } from '../components/all';
import { ago, bytes, dt, num } from '../format';

type Tab = 'users' | 'account' | 'ldap' | 'audit' | 'backup' | 'integrity' | 'forward';
const TABS: [Tab, string, boolean][] = [
  ['account', 'Hesabım ve 2FA', false], ['users', 'Kullanıcılar', true], ['ldap', 'LDAP / Active Directory', true], ['audit', 'Denetim kaydı', true],
  ['backup', 'Yedekleme', true], ['integrity', 'Log bütünlüğü', false], ['forward', 'Log iletme (SIEM)', true],
];

export function Admin({ me, params }: { me: Me; params: Record<string, string> }) {
  const isAdmin = me.role === 'admin';
  const [tab, setTab] = useState<Tab>((params.tab as Tab) ?? (isAdmin ? 'users' : 'account'));
  return (
    <>
      <div className="page-head">
        <div>
          <h2>Yönetim</h2>
          <p className="muted">Kullanıcılar, iki aşamalı doğrulama, LDAP, denetim kaydı, yapılandırma yedeği, log bütünlüğü ve başka bir SIEM'e log iletme.</p>
        </div>
      </div>
      <div className="seg" style={{ marginBottom: 14, flexWrap: 'wrap' }}>
        {TABS.filter(([, , adm]) => isAdmin || !adm).map(([t, l]) => <button key={t} type="button" className={tab === t ? 'on' : ''} onClick={() => setTab(t)}>{l}</button>)}
      </div>
      {tab === 'account' && <Account />}
      {tab === 'users' && isAdmin && <Users me={me} />}
      {tab === 'ldap' && isAdmin && <Ldap />}
      {tab === 'audit' && isAdmin && <Audit />}
      {tab === 'backup' && isAdmin && <Backup />}
      {tab === 'integrity' && <Integrity isAdmin={isAdmin} />}
      {tab === 'forward' && isAdmin && <Forward />}
    </>
  );
}

function useMsg() {
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const run = async (fn: () => Promise<unknown>, ok: string) => {
    setMsg(null);
    try { await fn(); setMsg({ ok: true, text: ok }); return true; }
    catch (e) { setMsg({ ok: false, text: e instanceof Error ? e.message : String(e) }); return false; }
  };
  const view = msg && <div className={msg.ok ? 'ok-box' : 'error'}>{msg.text}</div>;
  return { run, view };
}

// ------------------------------------------------------------------ hesabım

function Account() {
  const { data, reload } = useApi<{ username: string; role: string; source: string; totpEnabled: boolean; lastLogin?: string }>('/api/account');
  const [pw, setPw] = useState({ current: '', next: '', again: '' });
  const [setup, setSetup] = useState<{ secret: string; uri: string; qr: string } | null>(null);
  const [code, setCode] = useState('');
  const m = useMsg();
  if (!data) return <Loading />;
  const begin = async () => {
    const r = await api.post<{ secret: string; uri: string }>('/api/account/2fa/begin');
    setSetup({ ...r, qr: await QRCode.toDataURL(r.uri, { margin: 1, width: 220 }) });
  };
  return (
    <div className="grid2">
      <Card title="İki aşamalı doğrulama (2FA)">
        <p className="muted">Girişte şifreye ek olarak telefondaki doğrulama uygulamasının (Google Authenticator, Microsoft Authenticator, FortiToken Mobile vb.) ürettiği 6 haneli kod istenir.</p>
        {data.totpEnabled ? (
          <div className="form">
            <div className="ok-box">2FA açık.</div>
            <label>Kapatmak için güncel kod<input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" maxLength={6} /></label>
            <button className="btn ghost danger" type="button" onClick={async () => { if (await m.run(() => api.post('/api/account/2fa/disable', { code }), '2FA kapatıldı.')) { setCode(''); reload(); } }}>2FA'yı kapat</button>
          </div>
        ) : setup ? (
          <div className="form">
            <p>1. Uygulamada "hesap ekle" → QR kodu okutun:</p>
            <img src={setup.qr} alt="2FA QR kodu" width={220} height={220} style={{ background: '#fff', padding: 6, borderRadius: 8 }} />
            <p className="muted small">QR okutulamıyorsa anahtarı elle girin: <code className="mono">{setup.secret}</code></p>
            <label>2. Uygulamadaki 6 haneli kod<input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" maxLength={6} autoFocus /></label>
            <button className="btn primary" type="button" onClick={async () => { if (await m.run(() => api.post('/api/account/2fa/enable', { code }), '2FA açıldı. Bir sonraki girişte kod istenecek.')) { setSetup(null); setCode(''); reload(); } }}>Doğrula ve aç</button>
          </div>
        ) : <button className="btn primary" type="button" onClick={begin}>2FA'yı kur</button>}
        {m.view}
      </Card>
      <Card title="Hesap">
        <table className="kv"><tbody>
          <tr><th>Kullanıcı</th><td>{data.username}</td></tr>
          <tr><th>Rol</th><td>{data.role === 'admin' ? 'Yönetici' : 'İzleyici'}</td></tr>
          <tr><th>Kimlik kaynağı</th><td>{data.source === 'ldap' ? 'LDAP / Active Directory' : 'Yerel hesap'}</td></tr>
          <tr><th>Son giriş</th><td>{data.lastLogin ? dt(data.lastLogin) : '—'}</td></tr>
        </tbody></table>
        {data.source === 'local' && (
          <div className="form" style={{ marginTop: 12 }}>
            <h4 style={{ margin: 0 }}>Şifre değiştir</h4>
            <label>Mevcut şifre<input type="password" value={pw.current} onChange={(e) => setPw({ ...pw, current: e.target.value })} autoComplete="current-password" /></label>
            <label>Yeni şifre<input type="password" value={pw.next} onChange={(e) => setPw({ ...pw, next: e.target.value })} autoComplete="new-password" /></label>
            <label>Yeni şifre (tekrar)<input type="password" value={pw.again} onChange={(e) => setPw({ ...pw, again: e.target.value })} autoComplete="new-password" /></label>
            <p className="muted small">En az 10 karakter; büyük harf, küçük harf, rakam ve sembolden en az üçü.</p>
            <button className="btn primary" type="button" disabled={!pw.next || pw.next !== pw.again}
              onClick={async () => { if (await m.run(() => api.post('/api/account/password', { current: pw.current, new: pw.next }), 'Şifre değiştirildi.')) setPw({ current: '', next: '', again: '' }); }}>Şifreyi değiştir</button>
          </div>
        )}
      </Card>
    </div>
  );
}

// ------------------------------------------------------------------ kullanıcılar

interface U { id: number; username: string; role: string; source: string; totpEnabled: boolean; created: string; lastLogin?: string | null; lockedUntil?: string | null }

function Users({ me }: { me: Me }) {
  const { data, error, reload } = useApi<U[]>('/api/users');
  const [n, setN] = useState({ username: '', password: '', role: 'viewer' });
  const [reset, setReset] = useState<Record<string, string>>({});
  const m = useMsg();
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const upd = async (name: string, body: Record<string, unknown>, ok: string) => { if (await m.run(() => api.put(`/api/users/${encodeURIComponent(name)}`, body), ok)) reload(); };
  return (
    <>
      <Card title="Kullanıcılar">
        <table className="logs">
          <thead><tr><th>Kullanıcı</th><th>Rol</th><th>Kaynak</th><th>2FA</th><th>Son giriş</th><th>Durum</th><th></th></tr></thead>
          <tbody>{data.map((u) => (
            <tr key={u.id}>
              <td><b>{u.username}</b>{u.username === me.username && <span className="muted small"> (siz)</span>}</td>
              <td><select value={u.role} disabled={u.source === 'ldap'} onChange={(e) => upd(u.username, { role: e.target.value }, 'Rol güncellendi.')}>
                <option value="admin">Yönetici</option><option value="viewer">İzleyici</option></select></td>
              <td>{u.source === 'ldap' ? 'LDAP' : 'Yerel'}</td>
              <td>{u.totpEnabled ? <span className="pill good">açık</span> : <span className="muted">kapalı</span>}</td>
              <td className="small">{u.lastLogin ? ago(u.lastLogin) : '—'}</td>
              <td>{u.lockedUntil ? <span className="pill bad">kilitli</span> : '—'}</td>
              <td className="small" style={{ whiteSpace: 'nowrap' }}>
                {u.lockedUntil && <a onClick={() => upd(u.username, { unlock: true }, 'Kilit açıldı.')}>kilidi aç</a>}{' '}
                {u.totpEnabled && <a onClick={() => window.confirm(`${u.username} kullanıcısının 2FA'sı sıfırlansın mı?`) && upd(u.username, { resetTotp: true }, '2FA sıfırlandı.')}>2FA sıfırla</a>}{' '}
                {u.source === 'local' && (reset[u.username] !== undefined
                  ? <><input type="password" placeholder="yeni şifre" value={reset[u.username]} onChange={(e) => setReset({ ...reset, [u.username]: e.target.value })} style={{ width: 130 }} />
                    <a onClick={async () => { await upd(u.username, { password: reset[u.username] }, 'Şifre sıfırlandı.'); const r = { ...reset }; delete r[u.username]; setReset(r); }}> kaydet</a></>
                  : <a onClick={() => setReset({ ...reset, [u.username]: '' })}>şifre sıfırla</a>)}{' '}
                {u.username !== me.username && <a className="danger-text" onClick={async () => { if (window.confirm(`${u.username} silinsin mi?`) && await m.run(() => api.del(`/api/users/${encodeURIComponent(u.username)}`), 'Silindi.')) reload(); }}>sil</a>}
              </td>
            </tr>))}</tbody>
        </table>
        {m.view}
      </Card>
      <Card title="Yerel kullanıcı ekle">
        <div className="form" style={{ maxWidth: 520 }}>
          <div className="row2">
            <label>Kullanıcı adı<input value={n.username} onChange={(e) => setN({ ...n, username: e.target.value })} autoComplete="off" /></label>
            <label>Rol<select value={n.role} onChange={(e) => setN({ ...n, role: e.target.value })}><option value="viewer">İzleyici (yalnızca görüntüler)</option><option value="admin">Yönetici</option></select></label>
          </div>
          <label>Şifre<input type="password" value={n.password} onChange={(e) => setN({ ...n, password: e.target.value })} autoComplete="new-password" /></label>
          <button className="btn primary" type="button" onClick={async () => { if (await m.run(() => api.post('/api/users', n), 'Kullanıcı eklendi.')) { setN({ username: '', password: '', role: 'viewer' }); reload(); } }}>Ekle</button>
          <p className="muted small">LDAP açıksa, Active Directory kullanıcıları ilk girişte otomatik oluşturulur; rolleri grup üyeliğinden belirlenir.</p>
        </div>
      </Card>
    </>
  );
}

// ------------------------------------------------------------------ LDAP

interface LdapS { enabled: boolean; host?: string; port: number; certMode: string; certSha256?: string; bindFormat: string; baseDn?: string; userAttribute: string; adminGroup?: string; viewerGroup?: string; defaultViewer: boolean }

function Ldap() {
  const { data } = useApi<LdapS>('/api/ldap');
  const [s, setS] = useState<LdapS | null>(null);
  const [t, setT] = useState({ username: '', password: '' });
  const [res, setRes] = useState<{ ok: boolean; role?: string; error?: string } | null>(null);
  const m = useMsg();
  useEffect(() => { if (data) setS(data); }, [data]);
  if (!s) return <Loading />;
  return (
    <div className="grid2">
      <Card title={<label className="check"><input type="checkbox" checked={s.enabled} onChange={(e) => setS({ ...s, enabled: e.target.checked })} /> LDAP / Active Directory ile giriş</label>}>
        <div className="form">
          <div className="row2">
            <label>Sunucu (etki alanı denetleyicisi)<input value={s.host ?? ''} onChange={(e) => setS({ ...s, host: e.target.value })} placeholder="dc01.firma.local" /></label>
            <label>Port (LDAPS)<input type="number" value={s.port} onChange={(e) => setS({ ...s, port: Number(e.target.value) || 636 })} /></label>
          </div>
          <div className="row2">
            <label>Sertifika doğrulama<select value={s.certMode} onChange={(e) => setS({ ...s, certMode: e.target.value })}><option value="system">Windows sertifika deposu</option><option value="pinned">Sabit parmak izi (SHA-256)</option></select></label>
            {s.certMode === 'pinned' && <label>SHA-256 parmak izi<input value={s.certSha256 ?? ''} onChange={(e) => setS({ ...s, certSha256: e.target.value })} /></label>}
          </div>
          <label>Bağlanma adı biçimi<input value={s.bindFormat} onChange={(e) => setS({ ...s, bindFormat: e.target.value })} placeholder="{user}@firma.local" /></label>
          <label>Arama kökü (Base DN, grup kontrolü için)<input value={s.baseDn ?? ''} onChange={(e) => setS({ ...s, baseDn: e.target.value })} placeholder="DC=firma,DC=local" /></label>
          <div className="row2">
            <label>Yönetici grubu<input value={s.adminGroup ?? ''} onChange={(e) => setS({ ...s, adminGroup: e.target.value })} placeholder="Xenon-Admins veya tam DN" /></label>
            <label>İzleyici grubu<input value={s.viewerGroup ?? ''} onChange={(e) => setS({ ...s, viewerGroup: e.target.value })} placeholder="Xenon-Viewers" /></label>
          </div>
          <label className="check"><input type="checkbox" checked={s.defaultViewer} onChange={(e) => setS({ ...s, defaultViewer: e.target.checked })} /> Gruplarda olmayan ama doğrulanan herkes izleyici olsun</label>
          <p className="muted small">Yalnızca LDAPS (TLS, genelde 636) desteklenir; şifre ağda açık gönderilmez. Yerel hesaplar (ör. admin) her zaman yerel şifreyle girer. LDAP kullanıcıları için de 2FA açılabilir.</p>
          <button className="btn primary" type="button" onClick={() => m.run(() => api.put('/api/ldap', s), 'Kaydedildi.')}>Kaydet</button>
          {m.view}
        </div>
      </Card>
      <Card title="Bağlantı testi">
        <div className="form">
          <label>Kullanıcı adı<input value={t.username} onChange={(e) => setT({ ...t, username: e.target.value })} autoComplete="off" /></label>
          <label>Şifre<input type="password" value={t.password} onChange={(e) => setT({ ...t, password: e.target.value })} autoComplete="new-password" /></label>
          <button className="btn ghost" type="button" onClick={async () => { await api.put('/api/ldap', s); setRes(await api.post('/api/ldap/test', t)); }}>Kaydet ve test et</button>
          {res && (res.ok ? <div className="ok-box">Doğrulandı. Rol: {res.role === 'admin' ? 'Yönetici' : 'İzleyici'}</div> : <div className="error">{res.error}</div>)}
        </div>
      </Card>
    </div>
  );
}

// ------------------------------------------------------------------ denetim kaydı

const ACTION_LABEL: Record<string, string> = {
  login: 'Giriş', 'login-failed': 'Başarısız giriş', 'login-locked': 'Hesap kilitlendi', 'login-2fa-failed': 'Hatalı 2FA kodu', '2fa-enable': '2FA açıldı', '2fa-disable': '2FA kapatıldı',
  'password-change': 'Şifre değişti', 'user-create': 'Kullanıcı eklendi', 'user-update': 'Kullanıcı güncellendi', 'user-delete': 'Kullanıcı silindi', setup: 'İlk kurulum',
  'backup-download': 'Yedek indirildi', 'backup-restore': 'Yedekten geri yüklendi', 'rules-save': 'Uyarı kuralları kaydedildi',
};
function actionText(a: string) {
  if (ACTION_LABEL[a]) return ACTION_LABEL[a];
  const m = /^(POST|PUT|DELETE|PATCH) \/api\/(.+)$/.exec(a);
  if (!m) return a;
  const verb = m[1] === 'DELETE' ? 'Sildi' : m[1] === 'PUT' ? 'Güncelledi' : 'İşlem';
  return `${verb}: ${m[2]}`;
}

function Audit() {
  const [user, setUser] = useState('');
  const [q, setQ] = useState('');
  const [days, setDays] = useState(7);
  const { data, error } = useApi<{ id: number; ts: string; username?: string; ip?: string; action: string; detail?: string }[]>(`/api/audit${qs({ user, q, days, limit: 1000 })}`);
  return (
    <Card title="Denetim kaydı" actions={
      <div style={{ display: 'flex', gap: 8 }}>
        <input placeholder="Kullanıcı" value={user} onChange={(e) => setUser(e.target.value)} style={{ width: 120 }} />
        <input placeholder="İşlem ara" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 150 }} />
        <select value={days} onChange={(e) => setDays(Number(e.target.value))}><option value={1}>1 gün</option><option value={7}>7 gün</option><option value={30}>30 gün</option><option value={365}>1 yıl</option></select>
      </div>}>
      <p className="muted small">Girişler, başarısız denemeler ve paneldeki tüm değişiklikler (kim, ne zaman, hangi IP'den). İstek içerikleri ve şifreler kaydedilmez.</p>
      {error ? <ErrorBox error={error} /> : !data ? <Loading /> : data.length === 0 ? <Empty /> : (
        <div className="table-wrap"><table className="logs compact">
          <thead><tr><th>Zaman</th><th>Kullanıcı</th><th>IP</th><th>İşlem</th><th>Ayrıntı</th></tr></thead>
          <tbody>{data.map((r) => (
            <tr key={r.id} className={r.action.includes('failed') || r.action.includes('locked') ? 'row-down' : ''}>
              <td className="small">{dt(r.ts)}</td><td>{r.username ?? '—'}</td><td className="mono small">{r.ip ?? '—'}</td>
              <td title={r.action}>{actionText(r.action)}</td><td className="small wrap">{r.detail ?? ''}</td>
            </tr>))}</tbody>
        </table></div>
      )}
    </Card>
  );
}

// ------------------------------------------------------------------ yedekleme

function Backup() {
  const { data, reload } = useApi<{ auto: boolean; folder: string; files: { name: string; size: number; modified: string }[] }>('/api/backup');
  const [file, setFile] = useState<File | null>(null);
  const m = useMsg();
  if (!data) return <Loading />;
  const restore = async () => {
    if (!file || !window.confirm('Mevcut ayarlar, FortiGate cihaz kayıtları, izlenen cihazlar ve bilgi bankası yedektekilerle değiştirilecek. Devam edilsin mi?')) return;
    const text = await file.text();
    await m.run(async () => { const r = await api.post<{ note: string }>('/api/backup/restore', JSON.parse(text)); return r; }, 'Geri yüklendi. FortiGate bağlantıları için Xenon servisini yeniden başlatmanız önerilir.');
    reload();
  };
  return (
    <div className="grid2">
      <Card title="Yedek al">
        <p className="muted">Yedeğe şunlar dahildir: tüm ayarlar (uyarı kuralları, bildirimler, otomasyon, raporlar, tehdit listeleri, eskalasyon, LDAP, panolar), FortiGate cihaz kayıtları, izlenen cihazlar ve bilgi bankası.
          Loglar ve kullanıcı şifreleri dahil değildir. API anahtarı ve şifreler bu sunucunun anahtarıyla şifreli kalır: başka bir sunucuya geri yüklenirse yeniden girilmeleri gerekir.</p>
        <a className="btn primary" href="/api/backup/download">Yedeği indir (.json)</a>
        <label className="check" style={{ marginTop: 14 }}><input type="checkbox" checked={data.auto} onChange={async (e) => { await api.put(`/api/backup/auto?enabled=${e.target.checked}`, {}); reload(); }} /> Her gün otomatik yedek al (son 14 gün saklanır)</label>
        <p className="muted small">Klasör: <code>{data.folder}</code></p>
        {data.files.length > 0 && (
          <table className="top"><tbody>{data.files.map((f) => <tr key={f.name}><td><a href={`/api/backup/files/${f.name}`}>{f.name}</a></td><td className="right">{bytes(f.size)}</td></tr>)}</tbody></table>
        )}
      </Card>
      <Card title="Yedekten geri yükle">
        <div className="form">
          <input type="file" accept=".json,application/json" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
          <button className="btn ghost danger" type="button" disabled={!file} onClick={restore}>Geri yükle</button>
          {m.view}
        </div>
      </Card>
    </div>
  );
}

// ------------------------------------------------------------------ log bütünlüğü

interface Digest { day: string; firstId?: number; lastId?: number; count: number; hash: string; prevHash?: string; created: string }

function Integrity({ isAdmin }: { isAdmin: boolean }) {
  const { data, reload } = useApi<Digest[]>('/api/integrity');
  const [res, setRes] = useState<Record<string, { status: string; message: string }>>({});
  const [busy, setBusy] = useState<string | null>(null);
  if (!data) return <Loading />;
  const verify = async (day: string) => {
    setBusy(day);
    try { const r = await api.post<{ status: string; message: string }>(`/api/integrity/verify/${day}`); setRes((x) => ({ ...x, [day]: r })); }
    catch (e) { setRes((x) => ({ ...x, [day]: { status: 'error', message: e instanceof Error ? e.message : String(e) } })); }
    finally { setBusy(null); }
  };
  return (
    <Card title="Log bütünlüğü (günlük SHA-256 zinciri)" actions={isAdmin && <button className="btn ghost small" type="button" onClick={async () => { await api.post('/api/integrity/seal'); reload(); }}>Bekleyen günleri mühürle</button>}>
      <p className="muted small">Her gün bittiğinde o günün tüm log kayıtlarının özeti alınır ve bir önceki günün özetiyle zincirlenir. "Doğrula" ile loglar yeniden özetlenir: sonradan tek bir kayıt değiştirilmiş, silinmiş veya eklenmişse fark edilir (5651 / KVKK denetimlerinde kanıt bütünlüğü için).</p>
      {data.length === 0 ? <Empty text="Henüz mühürlenmiş gün yok (ilk mühür gece alınır)." /> : (
        <table className="logs compact">
          <thead><tr><th>Gün</th><th className="right">Kayıt</th><th>Özet (SHA-256)</th><th>Mühür zamanı</th><th></th><th>Sonuç</th></tr></thead>
          <tbody>{data.map((d) => (
            <tr key={d.day}>
              <td className="mono">{d.day}</td><td className="right">{num(d.count)}</td><td className="mono small" title={d.hash}>{d.hash.slice(0, 24)}…</td><td className="small">{dt(d.created)}</td>
              <td><button className="btn ghost small" type="button" disabled={busy === d.day} onClick={() => verify(d.day)}>{busy === d.day ? '…' : 'Doğrula'}</button></td>
              <td className="small">{res[d.day] && <span className={res[d.day].status === 'ok' ? 'ok-text' : res[d.day].status === 'purged' ? 'muted' : 'danger-text'}>{res[d.day].message}</span>}</td>
            </tr>))}</tbody>
        </table>
      )}
    </Card>
  );
}

// ------------------------------------------------------------------ log iletme

interface Target { id?: string; name: string; enabled: boolean; host: string; port: number; proto: string; filter: string; certSha256?: string | null }

function Forward() {
  const { data, reload } = useApi<{ settings: { targets: Target[] }; stats: Record<string, { sent: number; dropped: number; errors: number; lastError?: string; lastSent?: string }>; queueDropped: number }>('/api/forward', 15_000);
  const [t, setT] = useState<Target[] | null>(null);
  const m = useMsg();
  useEffect(() => { if (data && t === null) setT(data.settings.targets); }, [data, t]);
  if (!data || !t) return <Loading />;
  const upd = (i: number, p: Partial<Target>) => setT(t.map((x, n) => (n === i ? { ...x, ...p } : x)));
  return (
    <Card title="Başka bir SIEM / syslog sunucusuna log iletme">
      <p className="muted small">Gelen FortiGate logları ham haliyle (FortiGate biçiminde) iletilir. TCP/TLS'te RFC 6587 çerçeveleme kullanılır. TLS'te sunucu sertifikası doğrulanır (Windows deposu veya sabit parmak izi).</p>
      {t.map((x, i) => {
        const st = x.id ? data.stats[x.id] : undefined;
        return (
          <div key={i} className="fwd-row">
            <label className="check"><input type="checkbox" checked={x.enabled} onChange={(e) => upd(i, { enabled: e.target.checked })} /></label>
            <input placeholder="Ad" value={x.name} onChange={(e) => upd(i, { name: e.target.value })} style={{ width: 120 }} />
            <input placeholder="Adres" value={x.host} onChange={(e) => upd(i, { host: e.target.value })} style={{ width: 160 }} />
            <input type="number" value={x.port} onChange={(e) => upd(i, { port: Number(e.target.value) || 514 })} style={{ width: 80 }} />
            <select value={x.proto} onChange={(e) => upd(i, { proto: e.target.value })}><option value="udp">UDP</option><option value="tcp">TCP</option><option value="tls">TLS</option></select>
            <select value={x.filter} onChange={(e) => upd(i, { filter: e.target.value })}><option value="all">Tüm loglar</option><option value="security">Yalnızca güvenlik olayları</option><option value="ioc">Yalnızca tehdit listesi eşleşmeleri</option></select>
            {x.proto === 'tls' && <input placeholder="SHA-256 (isteğe bağlı)" value={x.certSha256 ?? ''} onChange={(e) => upd(i, { certSha256: e.target.value })} style={{ width: 180 }} />}
            <a className="muted" onClick={() => setT(t.filter((_, n) => n !== i))}>✕</a>
            {st && <span className="small muted">gönderilen {num(st.sent)} · hata {num(st.errors)}{st.lastError ? ` (${st.lastError})` : ''}{st.lastSent ? ` · son ${ago(st.lastSent)}` : ''}</span>}
          </div>
        );
      })}
      <div style={{ display: 'flex', gap: 8, marginTop: 10 }}>
        {t.length < 5 && <button className="btn ghost small" type="button" onClick={() => setT([...t, { name: '', enabled: true, host: '', port: 514, proto: 'udp', filter: 'all' }])}>+ Hedef</button>}
        <button className="btn primary small" type="button" onClick={async () => { if (await m.run(() => api.put('/api/forward', { targets: t }), 'Kaydedildi.')) { setT(null); reload(); } }}>Kaydet</button>
      </div>
      {data.queueDropped > 0 && <p className="warn-text small">Kuyruk dolduğu için {num(data.queueDropped)} log iletilemedi (hedef yavaş veya erişilemiyor).</p>}
      {m.view}
    </Card>
  );
}
