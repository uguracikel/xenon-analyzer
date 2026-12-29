import { useMemo, useState } from 'react';
import { api } from '../../api';
import { useApi } from '../../hooks';
import { Card, Chart, Empty, ErrorBox, Loading, Stat } from '../../components/all';
import { ago, dt } from '../../format';
import { timeLabel } from '../monitoring/common';

export interface Monitor {
  id: number; name: string; kind: string; host: string; port?: number | null; path?: string | null; hasCommunity: boolean; community?: string | null;
  deviceType?: string | null; group?: string | null; parent?: string | null; intervalSec: number; timeoutMs: number; failThreshold: number;
  enabled: boolean; tlsIgnore: boolean; note?: string | null; status?: string | null; lastChange?: string | null; lastCheck?: string | null;
  latencyMs?: number | null; lastError?: string | null; info?: string | null;
}
interface Row { monitor: Monitor; uptime24?: number | null; uptime7?: number | null; avgLatency?: number | null }
interface Resp { up: number; down: number; unknown: number; disabled: number; rows: Row[]; kinds: string[]; deviceTypes: string[] }
interface ScanHost { ip: string; ping: boolean; openPorts: number[]; guess: string; hostname?: string | null; vendor?: string | null; mac?: string | null; os?: string | null; monitorId?: number | null }
interface FgDev { id: number; name: string }

export const TYPE_LABEL: Record<string, string> = {
  camera: 'Kamera', nvr: 'NVR / DVR', server: 'Sunucu', switch: 'Switch', router: 'Router / Firewall', ap: 'Kablosuz erişim noktası',
  printer: 'Yazıcı', ups: 'UPS', pc: 'Bilgisayar', other: 'Diğer', fortigate: 'FortiGate',
};
export const TYPE_ICON: Record<string, string> = {
  camera: '📷', nvr: '📼', server: '🖥', switch: '🔀', router: '🛡', ap: '📶', printer: '🖨', ups: '🔋', pc: '💻', other: '◻', fortigate: '🛡',
};
const KIND_LABEL: Record<string, string> = { ping: 'Ping', tcp: 'TCP port', http: 'HTTP', https: 'HTTPS', snmp: 'SNMP v2c', rtsp: 'RTSP (kamera)' };
const KIND_HELP: Record<string, string> = {
  ping: 'ICMP yanıtı. Cihaz ping\'e izin vermiyorsa TCP port kontrolünü kullanın.',
  tcp: 'Belirtilen porta bağlantı açılıp kapatılır (ör. 3389 RDP, 22 SSH, 8000 Hikvision SDK, 37777 Dahua).',
  http: 'HTTP isteği; 500\'den küçük her yanıt (401 dahil) "çalışıyor" sayılır.',
  https: 'HTTPS isteği. Sertifika denetlenir; kendinden imzalı sertifikalı cihazlarda aşağıdaki seçeneği açın.',
  snmp: 'SNMP v2c GET (salt okunur): cihaz adı, açık kalma süresi ve açıklama okunur. İsteğe bağlı ek OID.',
  rtsp: 'Kamera/NVR görüntü servisine RTSP OPTIONS isteği (varsayılan port 554). Görüntü alınmaz.',
};
const DEFAULT_PORT: Record<string, number | undefined> = { https: 443, http: 80, snmp: 161, rtsp: 554 };

export function StatusDot({ s }: { s?: string | null }) {
  return <span className={`sdot s-${s ?? 'unknown'}`} title={s === 'up' ? 'Çalışıyor' : s === 'down' ? 'Erişilemiyor' : s === 'disabled' ? 'Kapalı' : 'Bekleniyor'} />;
}

const EMPTY: Monitor = { id: 0, name: '', kind: 'ping', host: '', hasCommunity: false, intervalSec: 60, timeoutMs: 2000, failThreshold: 2, enabled: true, tlsIgnore: false };

export function Monitors({ isAdmin, params, nav }: { isAdmin: boolean; params: Record<string, string>; nav: (p: string, params?: Record<string, string>) => void }) {
  const { data, error, reload } = useApi<Resp>('/api/noc/monitors', 15_000);
  const fgs = useApi<FgDev[]>('/api/monitoring/overview');
  const [edit, setEdit] = useState<Monitor | null>(null);
  const [detail, setDetail] = useState<number | null>(params.id ? Number(params.id) : null);
  const [group, setGroup] = useState('');
  const [status, setStatus] = useState('');
  const [q, setQ] = useState('');
  const [scan, setScan] = useState(false);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const groups = Array.from(new Set(data.rows.map((r) => r.monitor.group ?? ''))).filter(Boolean).sort();
  const rows = data.rows
    .filter((r) => !group || r.monitor.group === group)
    .filter((r) => !status || (status === 'down' ? r.monitor.status === 'down' : status === 'up' ? r.monitor.status === 'up' : !r.monitor.enabled))
    .filter((r) => !q || `${r.monitor.name} ${r.monitor.host} ${r.monitor.info ?? ''}`.toLowerCase().includes(q.toLowerCase()))
    .sort((a, b) => (a.monitor.status === 'down' ? 0 : 1) - (b.monitor.status === 'down' ? 0 : 1) || (a.monitor.group ?? '').localeCompare(b.monitor.group ?? '') || a.monitor.name.localeCompare(b.monitor.name));
  const parentName = (p?: string | null) => {
    if (!p) return null;
    if (p.startsWith('fg:')) return fgs.data?.find((d) => `fg:${d.id}` === p)?.name ?? p;
    return data.rows.find((r) => `mon:${r.monitor.id}` === p)?.monitor.name ?? p;
  };

  return (
    <>
      <div className="page-head">
        <div>
          <h2>Cihaz İzleme</h2>
          <p className="muted">Sunucu, switch, kamera, NVR, yazıcı, UPS ve diğer cihazların erişilebilirliği: ping, TCP port, HTTP(S), SNMP ve RTSP. Bir üst cihaz (ör. PoE switch) kapalıysa ona bağlı cihazların alarmı bastırılır.</p>
        </div>
        {isAdmin && (
          <div style={{ display: 'flex', gap: 8 }}>
            <button className="btn ghost" type="button" onClick={() => setScan(!scan)}>🔍 Ağı tara</button>
            <button className="btn primary" type="button" onClick={() => setEdit({ ...EMPTY })}>+ Cihaz ekle</button>
          </div>
        )}
      </div>
      <div className="stats">
        <Stat label="Çalışıyor" value={data.up} tone="ok" onClick={() => setStatus(status === 'up' ? '' : 'up')} />
        <Stat label="Erişilemiyor" value={data.down} tone={data.down > 0 ? 'danger' : undefined} onClick={() => setStatus(status === 'down' ? '' : 'down')} />
        <Stat label="Bekleniyor" value={data.unknown} />
        <Stat label="Kapalı (izlenmiyor)" value={data.disabled} onClick={() => setStatus(status === 'off' ? '' : 'off')} />
      </div>
      {scan && isAdmin && <Scanner fgs={fgs.data ?? []} monitors={data.rows.map((r) => r.monitor)} onDone={() => { reload(); }} />}
      <Card title="Cihazlar" actions={
        <div style={{ display: 'flex', gap: 8 }}>
          <input placeholder="Ara…" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 160 }} />
          {groups.length > 0 && <select value={group} onChange={(e) => setGroup(e.target.value)}><option value="">Tüm gruplar</option>{groups.map((g) => <option key={g}>{g}</option>)}</select>}
        </div>}>
        {data.rows.length === 0 ? (
          <Empty text={isAdmin ? 'Henüz izlenen cihaz yok. "Cihaz ekle" ile tek tek ekleyin veya "Ağı tara" ile kamera/NVR/yazıcı gibi cihazları bulun.' : 'Henüz izlenen cihaz yok.'} />
        ) : (
          <div className="table-wrap">
            <table className="logs">
              <thead><tr><th></th><th>Ad</th><th>Tür</th><th>Adres</th><th>Kontrol</th><th>Grup / bağlı olduğu</th><th className="right">Gecikme</th><th className="right">24 sa</th><th className="right">7 gün</th><th>Son değişim</th><th>Bilgi</th></tr></thead>
              <tbody>
                {rows.map(({ monitor: m, uptime24, uptime7 }) => (
                  <tr key={m.id} className={`clickable${m.status === 'down' ? ' row-down' : ''}`} onClick={() => setDetail(m.id)}>
                    <td><StatusDot s={m.enabled ? m.status : 'disabled'} /></td>
                    <td><b>{m.name}</b></td>
                    <td>{TYPE_ICON[m.deviceType ?? 'other']} {TYPE_LABEL[m.deviceType ?? 'other']}</td>
                    <td className="mono">{m.host}{m.port ? ':' + m.port : ''}</td>
                    <td>{KIND_LABEL[m.kind] ?? m.kind}</td>
                    <td className="small">{m.group ?? '—'}{m.parent ? <span className="muted"> · ↑ {parentName(m.parent)}</span> : null}</td>
                    <td className="right">{m.status === 'up' && m.latencyMs != null ? `${Math.round(m.latencyMs)} ms` : '—'}</td>
                    <td className="right"><Uptime v={uptime24} /></td>
                    <td className="right"><Uptime v={uptime7} /></td>
                    <td className="small">{m.lastChange ? ago(m.lastChange) : '—'}</td>
                    <td className="small wrap" title={m.lastError ?? m.info ?? ''}>{m.status === 'down' ? <span className="danger-text">{m.lastError}</span> : m.info ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      {detail != null && <MonitorDetail id={detail} isAdmin={isAdmin} parentName={parentName}
        onClose={() => setDetail(null)} onEdit={(m) => { setDetail(null); setEdit(m); }} nav={nav} />}
      {edit && <MonitorForm m={edit} fgs={fgs.data ?? []} monitors={data.rows.map((r) => r.monitor)} kinds={data.kinds} types={data.deviceTypes}
        onClose={() => setEdit(null)} onSaved={() => { setEdit(null); reload(); }} />}
    </>
  );
}

function Uptime({ v }: { v?: number | null }) {
  if (v == null) return <span className="muted">—</span>;
  const cls = v >= 99.9 ? 'ok-text' : v >= 99 ? 'warn-text' : 'danger-text';
  return <span className={cls}>%{v.toLocaleString('tr-TR', { maximumFractionDigits: v >= 99.9 ? 2 : 1 })}</span>;
}

function MonitorForm({ m, fgs, monitors, kinds, types, onClose, onSaved }: {
  m: Monitor; fgs: FgDev[]; monitors: Monitor[]; kinds: string[]; types: string[]; onClose: () => void; onSaved: () => void;
}) {
  const [f, setF] = useState<Monitor>({ ...m, community: null });
  const [msg, setMsg] = useState<string | null>(null);
  const [test, setTest] = useState<{ up: boolean; latencyMs?: number | null; error?: string | null; info?: string | null } | null>(null);
  const [busy, setBusy] = useState(false);
  const set = (p: Partial<Monitor>) => setF({ ...f, ...p });
  const body = () => ({ ...f, port: f.port || null });
  const save = async () => {
    setBusy(true); setMsg(null);
    try {
      if (f.id) await api.put(`/api/noc/monitors/${f.id}`, body());
      else await api.post('/api/noc/monitors', body());
      onSaved();
    } catch (e) { setMsg(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
  };
  const runTest = async () => {
    setBusy(true); setTest(null);
    try { setTest(await api.post('/api/noc/monitors/test', body())); }
    catch (e) { setMsg(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
  };
  const del = async () => {
    if (!confirmDelete(f.name)) return;
    await api.del(`/api/noc/monitors/${f.id}`);
    onSaved();
  };
  return (
    <div className="drawer-bg" onClick={onClose}>
      <aside className="drawer" onClick={(e) => e.stopPropagation()}>
        <header className="card-head"><h3>{f.id ? 'Cihazı düzenle' : 'Cihaz ekle'}</h3><button className="btn ghost" type="button" onClick={onClose}>Kapat ✕</button></header>
        <div className="form">
          <div className="row2">
            <label>Ad<input value={f.name} onChange={(e) => set({ name: e.target.value })} placeholder="ör. Depo kamera 3" /></label>
            <label>Cihaz türü<select value={f.deviceType ?? 'other'} onChange={(e) => set({ deviceType: e.target.value })}>
              {types.map((t) => <option key={t} value={t}>{TYPE_ICON[t]} {TYPE_LABEL[t] ?? t}</option>)}</select></label>
          </div>
          <div className="row2">
            <label>Kontrol türü<select value={f.kind} onChange={(e) => set({ kind: e.target.value, port: DEFAULT_PORT[e.target.value] ?? (e.target.value === 'tcp' ? f.port : null) })}>
              {kinds.map((k) => <option key={k} value={k}>{KIND_LABEL[k] ?? k}</option>)}</select></label>
            <label>IP adresi veya ad<input value={f.host} onChange={(e) => set({ host: e.target.value })} placeholder="192.168.1.64" /></label>
          </div>
          <p className="muted small">{KIND_HELP[f.kind]}</p>
          {f.kind !== 'ping' && (
            <div className="row2">
              <label>Port<input type="number" value={f.port ?? ''} onChange={(e) => set({ port: e.target.value ? Number(e.target.value) : null })} placeholder={String(DEFAULT_PORT[f.kind] ?? '')} /></label>
              {(f.kind === 'http' || f.kind === 'https') && <label>Yol<input value={f.path ?? ''} onChange={(e) => set({ path: e.target.value })} placeholder="/" /></label>}
              {f.kind === 'snmp' && <label>Ek OID (isteğe bağlı)<input value={f.path ?? ''} onChange={(e) => set({ path: e.target.value })} placeholder="1.3.6.1.2.1.33.1.2.4.0 (UPS pil %)" /></label>}
            </div>
          )}
          {f.kind === 'snmp' && (
            <label>SNMP community (salt okunur){f.hasCommunity && <span className="muted small"> — kayıtlı; değiştirmek için yazın</span>}
              <input type="password" value={f.community ?? ''} onChange={(e) => set({ community: e.target.value })} placeholder={f.hasCommunity ? '••••••••' : 'public'} autoComplete="off" /></label>
          )}
          {f.kind === 'https' && <label className="check"><input type="checkbox" checked={f.tlsIgnore} onChange={(e) => set({ tlsIgnore: e.target.checked })} /> Sertifikayı denetleme (kendinden imzalı sertifikalı kamera/NVR/yazıcı için; yalnızca erişilebilirlik ölçülür)</label>}
          <div className="row2">
            <label>Grup / konum<input value={f.group ?? ''} onChange={(e) => set({ group: e.target.value })} placeholder="ör. Depo, Merkez, Sivas" list="mon-groups" />
              <datalist id="mon-groups">{Array.from(new Set(monitors.map((x) => x.group).filter(Boolean))).map((g) => <option key={g!} value={g!} />)}</datalist></label>
            <label>Bağlı olduğu cihaz (topoloji)<select value={f.parent ?? ''} onChange={(e) => set({ parent: e.target.value || null })}>
              <option value="">— yok —</option>
              {fgs.map((d) => <option key={'fg' + d.id} value={`fg:${d.id}`}>🛡 {d.name}</option>)}
              {monitors.filter((x) => x.id !== f.id).map((x) => <option key={x.id} value={`mon:${x.id}`}>{TYPE_ICON[x.deviceType ?? 'other']} {x.name}</option>)}
            </select></label>
          </div>
          <div className="row3">
            <label>Kontrol aralığı (sn)<input type="number" min={15} value={f.intervalSec} onChange={(e) => set({ intervalSec: Number(e.target.value) || 60 })} /></label>
            <label>Zaman aşımı (ms)<input type="number" min={200} value={f.timeoutMs} onChange={(e) => set({ timeoutMs: Number(e.target.value) || 2000 })} /></label>
            <label>Kaç hatada "erişilemiyor"<input type="number" min={1} max={10} value={f.failThreshold} onChange={(e) => set({ failThreshold: Number(e.target.value) || 2 })} /></label>
          </div>
          <label>Not<input value={f.note ?? ''} onChange={(e) => set({ note: e.target.value })} placeholder="ör. Depo girişi, 2. kat koridor" /></label>
          <label className="check"><input type="checkbox" checked={f.enabled} onChange={(e) => set({ enabled: e.target.checked })} /> İzleme açık</label>
          {test && (test.up
            ? <div className="ok-box">Çalışıyor{test.latencyMs != null ? ` · ${Math.round(test.latencyMs)} ms` : ''}{test.info ? ` · ${test.info}` : ''}</div>
            : <div className="error">Erişilemedi: {test.error}</div>)}
          {msg && <div className="error">{msg}</div>}
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button className="btn primary" type="button" disabled={busy} onClick={save}>Kaydet</button>
            <button className="btn ghost" type="button" disabled={busy || !f.host} onClick={runTest}>Şimdi test et</button>
            {f.id > 0 && <button className="btn ghost danger" type="button" onClick={del}>Sil</button>}
          </div>
        </div>
      </aside>
    </div>
  );
}

function confirmDelete(name: string) {
  return window.confirm(`"${name}" izlemeden kaldırılsın mı? Geçmiş ölçümler de silinir.`);
}

interface DetailResp { monitor: Monitor; series: { ts: number; upRatio: number; latency?: number | null }[]; events: { id: number; ts: string; up: boolean; message?: string | null }[]; uptime?: number | null }

function MonitorDetail({ id, isAdmin, onClose, onEdit, parentName, nav }: {
  id: number; isAdmin: boolean; onClose: () => void; onEdit: (m: Monitor) => void; parentName: (p?: string | null) => string | null; nav: (p: string, params?: Record<string, string>) => void;
}) {
  const [hours, setHours] = useState(24);
  const { data, error } = useApi<DetailResp>(`/api/noc/monitors/${id}?hours=${hours}`, 30_000);
  const chart = useMemo(() => data && ({
    tooltip: { trigger: 'axis' }, legend: { top: 0 }, grid: { left: 50, right: 50, top: 30, bottom: 26 },
    xAxis: { type: 'category', data: data.series.map((p) => timeLabel(p.ts, hours)) },
    yAxis: [{ type: 'value', name: 'ms' }, { type: 'value', name: '%', max: 100, min: 0 }],
    series: [
      { name: 'Gecikme (ms)', type: 'line', smooth: true, showSymbol: false, data: data.series.map((p) => p.latency == null ? null : Math.round(p.latency * 10) / 10), itemStyle: { color: '#22d3ee' } },
      { name: 'Erişilebilirlik (%)', type: 'bar', yAxisIndex: 1, data: data.series.map((p) => Math.round(p.upRatio * 1000) / 10),
        itemStyle: { color: (p: { value: number }) => (p.value >= 100 ? 'rgba(16,185,129,0.35)' : p.value > 0 ? '#f59e0b' : '#f43f5e') } },
    ],
  }), [data, hours]);
  return (
    <div className="drawer-bg" onClick={onClose}>
      <aside className="drawer wide" onClick={(e) => e.stopPropagation()}>
        {error ? <ErrorBox error={error} /> : !data ? <Loading /> : (
          <>
            <header className="card-head">
              <h3><StatusDot s={data.monitor.enabled ? data.monitor.status : 'disabled'} /> {data.monitor.name}</h3>
              <div style={{ display: 'flex', gap: 8 }}>
                {isAdmin && <button className="btn ghost" type="button" onClick={() => onEdit(data.monitor)}>Düzenle</button>}
                <button className="btn ghost" type="button" onClick={onClose}>Kapat ✕</button>
              </div>
            </header>
            <table className="kv"><tbody>
              <tr><th>Adres</th><td className="mono">{data.monitor.host}{data.monitor.port ? ':' + data.monitor.port : ''} · {KIND_LABEL[data.monitor.kind]}</td></tr>
              <tr><th>Tür</th><td>{TYPE_ICON[data.monitor.deviceType ?? 'other']} {TYPE_LABEL[data.monitor.deviceType ?? 'other']}{data.monitor.group ? ` · ${data.monitor.group}` : ''}</td></tr>
              {data.monitor.parent && <tr><th>Bağlı olduğu</th><td>{parentName(data.monitor.parent)}</td></tr>}
              <tr><th>Son kontrol</th><td>{data.monitor.lastCheck ? dt(data.monitor.lastCheck) : '—'}{data.monitor.latencyMs != null && data.monitor.status === 'up' ? ` · ${Math.round(data.monitor.latencyMs)} ms` : ''}</td></tr>
              {data.monitor.info && <tr><th>Cihaz bilgisi</th><td>{data.monitor.info}</td></tr>}
              {data.monitor.lastError && data.monitor.status === 'down' && <tr><th>Hata</th><td className="danger-text">{data.monitor.lastError}</td></tr>}
              {data.monitor.note && <tr><th>Not</th><td>{data.monitor.note}</td></tr>}
              <tr><th>Erişilebilirlik</th><td>{data.uptime != null ? `%${data.uptime.toLocaleString('tr-TR')}` : '—'} (seçili aralık)</td></tr>
            </tbody></table>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 12 }}>
              <h4 style={{ margin: 0 }}>Gecikme ve erişilebilirlik</h4>
              <div className="seg">{[[6, '6 sa'], [24, '24 sa'], [168, '7 gün'], [720, '30 gün']].map(([h, l]) => <button key={h} type="button" className={hours === h ? 'on' : ''} onClick={() => setHours(h as number)}>{l}</button>)}</div>
            </div>
            {data.series.length === 0 ? <Empty text="Henüz ölçüm yok." /> : chart && <Chart option={chart} height={220} />}
            <h4>Kesinti geçmişi</h4>
            {data.events.length === 0 ? <p className="muted">Durum değişikliği yok.</p> : (
              <div className="timeline">
                {data.events.map((e) => (
                  <div key={e.id} className="tl-item">
                    <div className="tl-head"><span className={`pill ${e.up ? 'good' : 'bad'}`}>{e.up ? 'Düzeldi' : 'Kesinti'}</span> <span className="muted small">{dt(e.ts)}</span></div>
                    <div className="small">{e.message}</div>
                  </div>
                ))}
              </div>
            )}
            <p className="muted small" style={{ marginTop: 12 }}><a onClick={() => nav('kb', { rule: 'mon-down' })}>Bilgi bankası: erişilemeyen cihaz için kontrol adımları →</a></p>
          </>
        )}
      </aside>
    </div>
  );
}

function Scanner({ fgs, monitors, onDone }: { fgs: FgDev[]; monitors: Monitor[]; onDone: () => void }) {
  const [cidr, setCidr] = useState('192.168.100.0/24');
  const [hosts, setHosts] = useState<(ScanHost & { sel: boolean; name: string; type: string; kind: string; port?: number })[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [group, setGroup] = useState('');
  const [parent, setParent] = useState('');
  const run = async () => {
    setBusy(true); setMsg(null); setHosts(null);
    try {
      const r = await api.post<{ hosts: ScanHost[] }>('/api/noc/scan', { cidr });
      setHosts(r.hosts.map((h) => {
        const kind = h.openPorts.includes(554) ? 'rtsp' : h.ping ? 'ping' : h.openPorts.length ? 'tcp' : 'ping';
        return { ...h, sel: !h.monitorId && h.guess !== 'other' && h.guess !== 'pc', name: h.hostname ?? `${TYPE_LABEL[h.guess] ?? 'Cihaz'} ${h.ip.split('.').pop()}`, type: h.guess, kind,
          port: kind === 'tcp' ? h.openPorts[0] : kind === 'rtsp' ? 554 : undefined };
      }));
    } catch (e) { setMsg(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
  };
  const add = async () => {
    if (!hosts) return;
    const list = hosts.filter((h) => h.sel).map((h) => ({ name: h.name, host: h.ip, kind: h.kind, port: h.port ?? null, deviceType: h.type, group: group || null, parent: parent || null }));
    const r = await api.post<{ added: number; errors: string[] }>('/api/noc/monitors/bulk', list);
    setMsg(`${r.added} cihaz eklendi.${r.errors.length ? ' Hatalar: ' + r.errors.join('; ') : ''}`);
    setHosts(null);
    onDone();
  };
  const upd = (i: number, p: Partial<NonNullable<typeof hosts>[number]>) => hosts && setHosts(hosts.map((h, n) => (n === i ? { ...h, ...p } : h)));
  return (
    <Card title="Ağı tara: kamera, NVR, yazıcı, sunucu bul">
      <p className="muted small">Seçilen ağdaki (en fazla /24 = 256 adres) cihazlara ping ve yaygın portlara (554 RTSP, 80/443, 8000 Hikvision, 37777 Dahua, 34567 XMeye, 22, 23, 3389, 445, 9100) TCP bağlantısı denenir; bağlantı açılıp hemen kapatılır, cihazlarda değişiklik yapılmaz. Tarama 30-60 saniye sürebilir.</p>
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
        <input value={cidr} onChange={(e) => setCidr(e.target.value)} style={{ width: 200 }} />
        <button className="btn primary" type="button" disabled={busy} onClick={run}>{busy ? 'Taranıyor…' : 'Taramayı başlat'}</button>
        {msg && <span className="muted">{msg}</span>}
      </div>
      {hosts && (hosts.length === 0 ? <Empty text="Yanıt veren cihaz bulunamadı." /> : (
        <>
          <div className="table-wrap" style={{ marginTop: 12 }}>
            <table className="logs compact">
              <thead><tr><th></th><th>IP</th><th>Açık portlar</th><th>Ad</th><th>Tür</th><th>Kontrol</th><th>Envanter</th></tr></thead>
              <tbody>
                {hosts.map((h, i) => (
                  <tr key={h.ip}>
                    <td><input type="checkbox" checked={h.sel} disabled={!!h.monitorId} onChange={(e) => upd(i, { sel: e.target.checked })} /></td>
                    <td className="mono">{h.ip}{h.monitorId ? <span className="pill" style={{ marginLeft: 6 }}>izleniyor</span> : null}</td>
                    <td className="small">{h.openPorts.join(', ') || (h.ping ? 'yalnızca ping' : '—')}</td>
                    <td><input value={h.name} onChange={(e) => upd(i, { name: e.target.value })} /></td>
                    <td><select value={h.type} onChange={(e) => upd(i, { type: e.target.value })}>{Object.keys(TYPE_LABEL).filter((t) => t !== 'fortigate').map((t) => <option key={t} value={t}>{TYPE_LABEL[t]}</option>)}</select></td>
                    <td><select value={h.kind} onChange={(e) => upd(i, { kind: e.target.value, port: e.target.value === 'tcp' ? h.openPorts[0] : DEFAULT_PORT[e.target.value] })}>
                      {['ping', 'tcp', 'rtsp', 'http', 'https'].map((k) => <option key={k} value={k}>{KIND_LABEL[k]}</option>)}</select></td>
                    <td className="small muted">{[h.hostname, h.vendor, h.os, h.mac].filter(Boolean).join(' · ') || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginTop: 10, flexWrap: 'wrap' }}>
            <input placeholder="Grup (ör. Depo)" value={group} onChange={(e) => setGroup(e.target.value)} style={{ width: 160 }} />
            <select value={parent} onChange={(e) => setParent(e.target.value)}><option value="">Bağlı olduğu cihaz: yok</option>
              {fgs.map((d) => <option key={'fg' + d.id} value={`fg:${d.id}`}>🛡 {d.name}</option>)}
              {monitors.map((x) => <option key={x.id} value={`mon:${x.id}`}>{x.name}</option>)}</select>
            <button className="btn primary" type="button" disabled={!hosts.some((h) => h.sel)} onClick={add}>Seçilenleri izlemeye ekle ({hosts.filter((h) => h.sel).length})</button>
          </div>
        </>
      ))}
    </Card>
  );
}
