import { useMemo, useState } from 'react';
import { qs } from '../../api';
import { useApi } from '../../hooks';
import { Card, Chart, ErrorBox, Empty, Loading, TopList } from '../../components/all';
import { ago, bytes, dt, num } from '../../format';
import { useDeviceSelection } from '../../deviceSelection';
import { Hours, timeLabel } from '../monitoring/common';
import { Kpi } from '../noc/Sla';

interface Facet { key: string; count: number }
interface Resp { total: number; spam: number; blocked: number; viruses: number; mailTraffic: number; senders: Facet[]; recipients: Facet[]; actions: Facet[]; timeline: { ts: number; spam: number; other: number }[]; virusNames: Facet[] }
const ACT: Record<string, string> = { blocked: 'Engellendi', tagged: 'Etiketlendi (spam)', 'log-only': 'Yalnızca kaydedildi', discard: 'Atıldı', reject: 'Reddedildi', pass: 'Geçti' };

export function EmailSecurity({ nav }: { nav: (p: string, params?: Record<string, string>) => void }) {
  const [hours, setHours] = useState(24);
  const sel = useDeviceSelection();
  const { data, error } = useApi<Resp>(`/api/email${qs({ hours, device: sel.logDevices })}`, 60_000);
  const chart = useMemo(() => data && ({
    tooltip: { trigger: 'axis' }, legend: { top: 0 }, grid: { left: 40, right: 10, top: 30, bottom: 26 },
    xAxis: { type: 'category', data: data.timeline.map((t) => timeLabel(t.ts, hours)) }, yAxis: { type: 'value', minInterval: 1 },
    series: [{ name: 'Spam / engellenen', type: 'bar', stack: 'm', data: data.timeline.map((t) => t.spam), itemStyle: { color: '#f59e0b' } },
      { name: 'Diğer e-postalar', type: 'bar', stack: 'm', data: data.timeline.map((t) => t.other), itemStyle: { color: '#3b82f6' } }],
  }), [data, hours]);
  const tr = useApi<Traffic>(`/api/email/traffic${qs({ hours, device: sel.logDevices })}`, 60_000);
  const [q, setQ] = useState('');
  const [spam, setSpam] = useState(false);
  const msgs = useApi<Msg[]>(`/api/email/messages${qs({ hours, device: sel.logDevices, q: q || undefined, spam: spam ? 'true' : undefined })}`, 60_000);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const none = data.total === 0 && data.viruses === 0;
  return (
    <>
      <div className="page-head">
        <div>
          <h2>E-posta Takibi</h2>
          <p className="muted">FortiGate'ten geçen e-posta: kim hangi e-posta servisini kullanıyor, ne kadar gönderip alıyor; e-posta filtresi açıksa gönderen, alıcı, konu, spam ve virüsler.</p>
        </div>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>{sel.picker}<Hours hours={hours} set={setHours} /></div>
      </div>
      {tr.error ? <ErrorBox error={tr.error} /> : !tr.data ? <Loading /> : <TrafficView t={tr.data} hours={hours} nav={nav} />}
      <h3 style={{ margin: '22px 0 10px' }}>E-posta filtresi: iletiler, spam ve virüs</h3>
      {none ? (
        <div className="warn-box">
          Bu aralıkta e-posta filtresi logu yok; gönderen, alıcı ve konu bu yüzden gösterilemiyor. Bu bilgi yalnızca FortiGate'ten geçen SMTP, POP3 veya IMAP trafiğine
          bir <b>e-posta filtre profili</b> (Security Profiles → Email Filter) uygulanırsa gelir. Bağlantı şifreliyse ayrıca SSL derin inceleme gerekir.
          Microsoft 365 ve Gmail'in web/uygulama trafiğinde FortiGate iletileri göremez; yukarıdaki trafik bölümü bu servisleri de gösterir.
        </div>
      ) : (<>
      <div className="kpis">
        <Kpi label="Filtrelenen e-posta" value={num(data.total)} />
        <Kpi label="Spam / şüpheli" value={`${num(data.spam)}${data.total ? ` (%${Math.round((data.spam * 100) / data.total)})` : ''}`} tone={data.spam ? 'warn' : undefined} />
        <Kpi label="Engellenen" value={num(data.blocked)} />
        <Kpi label="E-postada virüs" value={num(data.viruses)} tone={data.viruses ? 'danger' : 'ok'} onClick={() => nav('security')} />
      </div>
      <Card title="Zaman içinde">{chart && <Chart option={chart} height={220} />}</Card>
      <div className="row3">
        <Card title="En çok gönderen adresler"><TopList items={data.senders} keyLabel="Gönderen" /></Card>
        <Card title="En çok e-posta alanlar"><TopList items={data.recipients} keyLabel="Alıcı" /></Card>
        <Card title="Aksiyonlar"><TopList items={data.actions.map((a) => ({ ...a, key: ACT[a.key] ?? a.key }))} keyLabel="Aksiyon" /></Card>
      </div>
      {data.virusNames.length > 0 && <Card title="E-postada yakalanan virüsler"><TopList items={data.virusNames} keyLabel="Virüs" /></Card>}
      <Card title="İletiler" actions={
        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
          <input placeholder="Gönderen, alıcı veya konu…" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: 230 }} />
          <label className="check small"><input type="checkbox" checked={spam} onChange={(e) => setSpam(e.target.checked)} /> Yalnızca spam</label>
        </div>}>
        {msgs.error ? <ErrorBox error={msgs.error} /> : !msgs.data ? <Loading /> : msgs.data.length === 0 ? <Empty text="Eşleşen ileti yok." /> : (
          <div className="table-wrap" style={{ maxHeight: 420, overflowY: "auto" }}><table className="logs">
            <thead><tr><th>Zaman</th><th>Gönderen</th><th>Alıcı</th><th>Konu</th><th>Ek</th><th className="right">Boyut</th><th>Sonuç</th><th>Neden</th></tr></thead>
            <tbody>{msgs.data.map((m) => (
              <tr key={m.id}><td className="small">{dt(m.ts)}</td><td>{m.from ?? '—'}</td><td>{m.to ?? '—'}</td><td className="wrap">{m.subject ?? '—'}</td>
                <td>{m.attachment === 'yes' ? 'var' : m.attachment === 'no' ? 'yok' : '—'}</td><td className="right">{m.size && !isNaN(Number(m.size)) ? bytes(Number(m.size)) : '—'}</td>
                <td>{ACT[m.action ?? ''] ?? m.action ?? '—'}</td><td className="small wrap">{m.reason ?? '—'}</td></tr>))}</tbody>
          </table></div>
        )}
      </Card>
      </>)}
    </>
  );
}

interface Msg { id: number; ts: string; from?: string | null; to?: string | null; subject?: string | null; action?: string | null; size?: string | null; attachment?: string | null; reason?: string | null }
interface MCount { key: string; sessions: number; sent: number; rcvd: number; users: number }
interface MUser { who: string; ip?: string | null; providers: string[]; sessions: number; sent: number; rcvd: number; last: string }
interface Traffic {
  sessions: number; users: number; sent: number; rcvd: number; denied: number; inbound: number; truncated: boolean; providers: MCount[]; protocols: MCount[]; topUsers: MUser[];
  directSmtp: { who: string; ip?: string | null; sessions: number; servers: number; denied: number; last: string }[]; plainUsers: MUser[]; timeline: { ts: number; sent: number; rcvd: number; sessions: number }[];
}

function TrafficView({ t, hours, nav }: { t: Traffic; hours: number; nav: (p: string, params?: Record<string, string>) => void }) {
  const chart = useMemo(() => ({
    tooltip: { trigger: 'axis', valueFormatter: (v: number) => bytes(v) }, legend: { top: 0 }, grid: { left: 70, right: 10, top: 30, bottom: 26 },
    xAxis: { type: 'category', data: t.timeline.map((x) => timeLabel(x.ts, hours)) }, yAxis: { type: 'value', axisLabel: { formatter: (v: number) => bytes(v) } },
    series: [{ name: 'Gönderilen', type: 'bar', data: t.timeline.map((x) => x.sent), itemStyle: { color: '#f59e0b' } }, { name: 'Alınan', type: 'bar', data: t.timeline.map((x) => x.rcvd), itemStyle: { color: '#3b82f6' } }],
  }), [t, hours]);
  const open = (u: { who: string; ip?: string | null }) => nav('discover', u.who === u.ip ? { ip: u.who } : { who: u.who });
  if (t.sessions === 0 && t.directSmtp.length === 0 && t.inbound === 0) return <Card><Empty text="Bu aralıkta e-posta trafiği görülmedi." /></Card>;
  const counts = (rows: MCount[], label: string) => (
    <table className="top"><thead><tr><th>{label}</th><th className="right">Kişi</th><th className="right">Oturum</th><th className="right">Gönderilen</th><th className="right">Alınan</th></tr></thead>
      <tbody>{rows.map((p) => <tr key={p.key}><td>{p.key}</td><td className="right">{num(p.users)}</td><td className="right">{num(p.sessions)}</td><td className="right">{bytes(p.sent)}</td><td className="right">{bytes(p.rcvd)}</td></tr>)}</tbody></table>
  );
  return (
    <>
      {t.truncated && <div className="warn-box" style={{ marginBottom: 12 }}>Kayıt sayısı çok fazla: yalnızca en yeni 300.000 kayıt hesaba katıldı. Daha kısa bir aralık seçin.</div>}
      <div className="kpis">
        <Kpi label="E-posta kullanan kişi / cihaz" value={num(t.users)} />
        <Kpi label="E-posta oturumu" value={num(t.sessions)} />
        <Kpi label="Gönderilen" value={bytes(t.sent)} />
        <Kpi label="Alınan" value={bytes(t.rcvd)} />
        <Kpi label="Dışarıdan gelen bağlantı" value={num(t.inbound)} />
        <Kpi label="Engellenen bağlantı" value={num(t.denied)} tone={t.denied ? 'warn' : undefined} />
      </div>
      <Card title="E-posta trafiği">{t.timeline.length ? <Chart option={chart} height={210} /> : <Empty />}</Card>
      <div className="grid2">
        <Card title="E-posta servisleri">{counts(t.providers, 'Servis / sunucu')}</Card>
        <Card title="Protokoller">{counts(t.protocols, 'Protokol')}</Card>
      </div>
      <Card title="Kim ne kadar gönderiyor">
        <div className="table-wrap" style={{ maxHeight: 420, overflowY: "auto" }}><table className="logs">
          <thead><tr><th>Kullanıcı / bilgisayar</th><th>IP</th><th>Servisler</th><th className="right">Oturum</th><th className="right">Gönderilen</th><th className="right">Alınan</th><th>Son</th></tr></thead>
          <tbody>{t.topUsers.map((u) => (
            <tr key={u.who} className="clickable" onClick={() => open(u)}><td><b>{u.who}</b></td><td className="mono">{u.ip}</td><td className="small wrap">{u.providers.join(', ')}</td>
              <td className="right">{num(u.sessions)}</td><td className="right">{bytes(u.sent)}</td><td className="right">{bytes(u.rcvd)}</td><td className="small">{ago(u.last)}</td></tr>))}</tbody>
        </table></div>
      </Card>
      <div className="grid2">
        <Card title="Doğrudan SMTP (port 25) gönderenler">
          <p className="muted small">Port 25'ten internete normalde yalnızca e-posta sunucusu çıkar. Bir bilgisayar çok sayıda farklı sunucuya bağlanıyorsa spam gönderen bir zararlı yazılım olabilir. Yazıcı ve kameralar da bu portu kullanabilir.</p>
          {t.directSmtp.length === 0 ? <Empty text="Port 25'ten doğrudan gönderen yok." /> : (
            <table className="top"><thead><tr><th>Cihaz</th><th className="right">Farklı sunucu</th><th className="right">Bağlantı</th><th className="right">Engellenen</th></tr></thead>
              <tbody>{t.directSmtp.map((d) => <tr key={d.who} className="clickable" onClick={() => open(d)}><td>{d.who} <span className="muted small mono">{d.ip !== d.who ? d.ip : ''}</span></td>
                <td className={`right ${d.servers >= 10 ? 'danger-text' : ''}`}>{num(d.servers)}</td><td className="right">{num(d.sessions)}</td><td className="right">{num(d.denied)}</td></tr>)}</tbody></table>
          )}
        </Card>
        <Card title="Şifresiz olabilecek bağlantılar (POP3 110 / IMAP 143)">
          <p className="muted small">Bu portlarda şifre ağda açık gidebilir (STARTTLS kullanılıyorsa gitmez; FortiGate trafik logu bunu ayırt etmez). E-posta programında 995 veya 993 portuna geçilmesi önerilir.</p>
          {t.plainUsers.length === 0 ? <Empty text="110 veya 143 kullanan yok." /> : (
            <table className="top"><thead><tr><th>Cihaz</th><th>Sunucu</th><th className="right">Oturum</th></tr></thead>
              <tbody>{t.plainUsers.map((u) => <tr key={u.who} className="clickable" onClick={() => open(u)}><td>{u.who}</td><td className="small">{u.providers.join(', ')}</td><td className="right">{num(u.sessions)}</td></tr>)}</tbody></table>
          )}
        </Card>
      </div>
    </>
  );
}
