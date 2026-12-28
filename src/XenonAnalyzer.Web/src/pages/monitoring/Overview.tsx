import { Card, ErrorBox, Loading } from '../../components/all';
import { useApi } from '../../hooks';
import { ago, duration, num } from '../../format';
import { Gauge, NoDevice, StatusPill, type Overview as O } from './common';

export function FgOverview() {
  const { data, error } = useApi<O[]>('/api/monitoring/overview', 15_000);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;

  return (
    <>
      <div className="page-head">
        <div>
          <h2>FortiGate Monitoring — Genel Bakış</h2>
          <p className="muted">Tüm cihazların sağlık durumu. Veriler salt okunur REST API ile toplanır; Xenon FortiGate'e hiçbir koşulda yazmaz.</p>
        </div>
      </div>
      {data.length === 0 ? <Card><NoDevice /></Card> : (
        <>
          <div className="fg-grid">
            {data.map((d) => (
              <Card key={d.id} title={<>{d.name} <span className="mono muted small">{d.host}</span></>} actions={<StatusPill d={d} />}>
                <div className="small muted" style={{ marginBottom: 10 }}>
                  {d.model ?? '—'} · {d.version ?? '—'} · seri {d.serial ?? '—'}
                  {d.lastSuccess && <> · son veri {ago(d.lastSuccess)}</>}
                </div>
                {d.notReady && <div className="warn-box small">{d.notReady} <a href="#/devices">Ayarla</a></div>}
                {d.lastError && !d.notReady && <div className="error small">{d.lastError}</div>}
                <div className="gauges">
                  <Gauge label="CPU" value={d.cpu} />
                  <Gauge label="RAM" value={d.mem} />
                  <Gauge label="Disk" value={d.disk} />
                </div>
                <div className="kv-grid">
                  <div><span className="muted small">Oturum</span><b>{num(d.sessions)}</b></div>
                  <div><span className="muted small">Yeni oturum/sn</span><b>{num(d.setupRate)}</b></div>
                  <div><span className="muted small">Sıcaklık</span><b>{d.tempMax == null ? 'yok' : `${Math.round(d.tempMax)} °C`}</b></div>
                  <div><span className="muted small">Çalışma süresi</span><b>{d.uptime == null ? 'yok' : duration(d.uptime)}</b></div>
                  <div><span className="muted small">WAN</span><b className={d.wanTotal > 0 && d.wanUp < d.wanTotal ? 'danger-text' : ''}>{d.wanTotal ? `${d.wanUp}/${d.wanTotal} açık` : '—'}</b></div>
                  <div><span className="muted small">Site-to-site VPN</span><b className={d.vpnTotal > 0 && d.vpnUp < d.vpnTotal ? 'warn-text' : ''}>{d.vpnTotal ? `${d.vpnUp}/${d.vpnTotal} açık` : '—'}</b></div>
                  <div><span className="muted small">Uzak kullanıcı (IPsec / SSL)</span><b>{num(d.dialupUp ?? null)} / {num(d.sslUsers ?? null)}</b></div>
                  <div><span className="muted small">HA</span><b>{d.haMode ?? '—'}{d.haMembers ? ` (${d.haMembers} üye)` : ''}</b></div>
                  <div><span className="muted small">Syslog</span><b>{d.syslog ? ago(d.syslog.lastSeen) : 'gelmiyor'}</b></div>
                </div>
              </Card>
            ))}
          </div>
          {data.length > 1 && (
            <Card title="Cihaz karşılaştırması">
              <div className="table-wrap">
                <table className="logs">
                  <thead><tr><th>Cihaz</th><th>Durum</th><th>CPU</th><th>RAM</th><th>Disk</th><th>Oturum</th><th>Yeni/sn</th><th>WAN</th><th>VPN</th><th>Sürüm</th></tr></thead>
                  <tbody>{data.map((d) => (
                    <tr key={d.id}><td>{d.name}</td><td><StatusPill d={d} /></td><td>{d.cpu == null ? '—' : `%${Math.round(d.cpu)}`}</td><td>{d.mem == null ? '—' : `%${Math.round(d.mem)}`}</td>
                      <td>{d.disk == null ? '—' : `%${Math.round(d.disk)}`}</td><td>{num(d.sessions)}</td><td>{num(d.setupRate)}</td>
                      <td>{d.wanTotal ? `${d.wanUp}/${d.wanTotal}` : '—'}</td><td>{d.vpnTotal ? `${d.vpnUp}/${d.vpnTotal}` : '—'}</td><td>{d.version ?? '—'}</td></tr>
                  ))}</tbody>
                </table>
              </div>
            </Card>
          )}
        </>
      )}
    </>
  );
}
