import { useState } from 'react';
import { api } from '../api';
import { useApi } from '../hooks';
import { Card, Empty, ErrorBox, Loading } from '../components/all';
import { ago, dt, num } from '../format';

interface DeviceRow {
  id: number; name: string; host: string; port: number; syslogSource?: string; hasToken: boolean; certPinned: boolean;
  serial?: string; model?: string; version?: string; hostname?: string; lastCheck?: string; lastStatus?: string;
  suggestedServerIp?: string; logs?: { count: number; lastSeen: string } | null;
}

type Result = { ok: boolean; message: string };

const empty = { name: '', host: '', port: '443', syslogSource: '', apiToken: '' };

export function Devices() {
  const { data, error, reload } = useApi<DeviceRow[]>('/api/devices', 10_000);
  const [form, setForm] = useState(empty);
  const [editId, setEditId] = useState<number | null>(null);
  const [msg, setMsg] = useState<Record<number, Result>>({});
  const [formMsg, setFormMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState<number | 'form' | null>(null);
  const [opts, setOpts] = useState<Record<number, { serverIp: string; reliable: boolean; overwrite: boolean }>>({});

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;

  const submit = async () => {
    setBusy('form'); setFormMsg(null);
    try {
      const body = { name: form.name, host: form.host, port: Number(form.port) || 443, syslogSource: form.syslogSource || null, apiToken: form.apiToken || null };
      if (editId) await send('PUT', `/api/devices/${editId}`, body); else await api.post('/api/devices', body);
      setForm(empty); setEditId(null); reload();
    } catch (e) { setFormMsg(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(null); }
  };

  const action = async (d: DeviceRow, kind: 'test' | 'configure' | 'delete' | 'reset') => {
    if (kind === 'delete' && !confirm(`${d.name} silinsin mi? (FortiGate'teki ayarlar değişmez)`)) return;
    setBusy(d.id);
    try {
      if (kind === 'test') setMsg({ ...msg, [d.id]: await api.post<Result>(`/api/devices/${d.id}/test`) });
      else if (kind === 'configure') {
        const o = opts[d.id] ?? { serverIp: d.suggestedServerIp ?? '', reliable: true, overwrite: false };
        if (!confirm(`${d.name} (${d.host}) üzerinde syslog ayarı değiştirilecek:\n\nSunucu: ${o.serverIp || d.suggestedServerIp}\nMod: ${o.reliable ? 'TCP reliable (601)' : 'UDP (514)'}\nAyrıca: forward/local trafik logları ve engellenen yerel bağlantı logları açılacak.\n\nDevam edilsin mi?`)) return;
        setMsg({ ...msg, [d.id]: await api.post<Result>(`/api/devices/${d.id}/configure-syslog`, o) });
      } else if (kind === 'reset') {
        await api.post(`/api/devices/${d.id}/reset-cert`);
        setMsg({ ...msg, [d.id]: { ok: true, message: 'Sertifika sıfırlandı; bir sonraki bağlantıda yeniden öğrenilecek.' } });
      } else {
        await send('DELETE', `/api/devices/${d.id}`);
      }
      reload();
    } catch (e) {
      setMsg({ ...msg, [d.id]: { ok: false, message: e instanceof Error ? e.message : String(e) } });
    } finally { setBusy(null); }
  };

  return (
    <>
      <div className="page-head">
        <div>
          <h2>FortiGate Cihazları</h2>
          <p className="muted">Cihaz ekleyin, bağlantıyı test edin ve syslog ayarını tek tıkla yapın. Eklenen cihazlar otomatik olarak log izin listesine alınır.</p>
        </div>
      </div>

      <Card title="Kayıtlı cihazlar">
        {data.length === 0 ? <Empty text="Henüz cihaz eklenmedi. Aşağıdaki formdan ekleyin." /> : (
          <div className="devices">
            {data.map((d) => {
              const o = opts[d.id] ?? { serverIp: d.suggestedServerIp ?? '', reliable: true, overwrite: false };
              const live = d.logs && Date.now() - new Date(d.logs.lastSeen).getTime() < 5 * 60_000;
              return (
                <div className="device" key={d.id}>
                  <div className="device-head">
                    <div>
                      <b>{d.name}</b> <span className="mono muted">{d.host}:{d.port}</span>
                      <div className="small muted">
                        {d.model ?? '—'} · {d.version ?? '—'} · seri {d.serial ?? '—'}
                        {d.lastCheck && <> · son kontrol {dt(d.lastCheck)}</>}
                      </div>
                    </div>
                    <div>
                      <span className={`pill ${live ? 'good' : 'bad'}`}>{live ? `Log geliyor (${num(d.logs!.count)})` : d.logs ? `Son log ${ago(d.logs.lastSeen)}` : 'Log gelmiyor'}</span>
                    </div>
                  </div>
                  {!d.hasToken && <div className="warn-box small">API anahtarı girilmemiş: test ve otomatik yapılandırma için gerekli (Düzenle).</div>}
                  <div className="device-actions">
                    <label>Xenon sunucu IP<input value={o.serverIp} placeholder={d.suggestedServerIp} onChange={(e) => setOpts({ ...opts, [d.id]: { ...o, serverIp: e.target.value } })} style={{ width: 150 }} /></label>
                    <label className="check"><input type="checkbox" checked={o.reliable} onChange={(e) => setOpts({ ...opts, [d.id]: { ...o, reliable: e.target.checked } })} /> TCP (reliable, önerilen)</label>
                    <label className="check"><input type="checkbox" checked={o.overwrite} onChange={(e) => setOpts({ ...opts, [d.id]: { ...o, overwrite: e.target.checked } })} /> Mevcut ayarın üzerine yaz</label>
                    <span style={{ flex: 1 }} />
                    <button className="btn ghost" disabled={busy === d.id || !d.hasToken} onClick={() => action(d, 'test')} type="button">Bağlantıyı test et</button>
                    <button className="btn primary" disabled={busy === d.id || !d.hasToken} onClick={() => action(d, 'configure')} type="button">Syslog'u yapılandır</button>
                    <button className="btn ghost" onClick={() => { setEditId(d.id); setForm({ name: d.name, host: d.host, port: String(d.port), syslogSource: d.syslogSource ?? '', apiToken: '' }); }} type="button">Düzenle</button>
                    {d.certPinned && <button className="btn ghost" onClick={() => action(d, 'reset')} type="button" title="FortiGate değiştiyse veya sertifikası yenilendiyse">Sertifikayı sıfırla</button>}
                    <button className="btn ghost" onClick={() => action(d, 'delete')} type="button">Sil</button>
                  </div>
                  {msg[d.id] && <div className={msg[d.id].ok ? 'ok-box' : 'error'}>{msg[d.id].message}</div>}
                  {!msg[d.id] && d.lastStatus && d.lastStatus !== 'ok' && <div className="error small">Son hata: {d.lastStatus}</div>}
                </div>
              );
            })}
          </div>
        )}
      </Card>

      <div className="grid2">
        <Card title={editId ? 'Cihazı düzenle' : 'Cihaz ekle'}>
          <form className="form" onSubmit={(e) => { e.preventDefault(); submit(); }}>
            <label>Ad<input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Merkez FortiGate" required /></label>
            <div className="row2">
              <label>IP adresi<input value={form.host} onChange={(e) => setForm({ ...form, host: e.target.value })} placeholder="192.168.100.200" required /></label>
              <label>Yönetim (HTTPS) portu<input value={form.port} onChange={(e) => setForm({ ...form, port: e.target.value.replace(/\D/g, '') })} placeholder="443" /></label>
            </div>
            <label>REST API anahtarı {editId && <span className="small">(değiştirmeyecekseniz boş bırakın)</span>}<input type="password" value={form.apiToken} onChange={(e) => setForm({ ...form, apiToken: e.target.value })} autoComplete="off" /></label>
            <label>Syslog kaynak IP'si (isteğe bağlı)<input value={form.syslogSource} onChange={(e) => setForm({ ...form, syslogSource: e.target.value })} placeholder="Boşsa yukarıdaki IP" /></label>
            {formMsg && <div className="error">{formMsg}</div>}
            <div style={{ display: 'flex', gap: 8 }}>
              <button className="btn primary" disabled={busy === 'form'} type="submit">{editId ? 'Kaydet' : 'Ekle'}</button>
              {editId && <button className="btn ghost" onClick={() => { setEditId(null); setForm(empty); }} type="button">Vazgeç</button>}
            </div>
          </form>
        </Card>
        <Card title="REST API anahtarı nasıl alınır?">
          <ol className="steps">
            <li>FortiGate'te <b>System → Admin Profiles → Create New</b>: ad <code>xenon</code>, <b>Log &amp; Report: Read/Write</b>, <b>System: Read</b>, diğerleri <b>None</b>.</li>
            <li><b>System → Administrators → Create New → REST API Admin</b>: kullanıcı adı <code>xenon-api</code>, profil <code>xenon</code>.</li>
            <li><b>Trusted Hosts</b> kısmına yalnızca Xenon sunucusunun IP'sini yazın (ör. <code>{data[0]?.suggestedServerIp ?? '192.168.100.55'}/32</code>).</li>
            <li>OK'e basınca gösterilen anahtarı kopyalayıp buraya yapıştırın (FortiGate anahtarı yalnızca bir kez gösterir).</li>
          </ol>
          <p className="muted small">Anahtar Xenon veritabanında şifreli saklanır ve panelde bir daha gösterilmez. FortiGate'in sertifikası ilk bağlantıda kaydedilir; sonradan değişirse bağlantı reddedilir (araya girme saldırılarına karşı).</p>
        </Card>
      </div>
    </>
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
