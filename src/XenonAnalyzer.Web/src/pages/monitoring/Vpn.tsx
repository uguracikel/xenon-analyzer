import { useDeviceSelection } from '../../deviceSelection';
import { useMemo, useState } from 'react';
import { Card, Chart, Empty, Loading } from '../../components/all';
import { useApi } from '../../hooks';
import { bytes, dt, duration } from '../../format';
import { Hours, NoDevice, lineOption, type Series, DeviceSections, type Overview } from './common';
import type { StateResp, Tunnel } from './WanLan';

export function MonVpn() {
  const sel = useDeviceSelection();
  const [hours, setHours] = useState(24);
  if (!sel.devices) return <Loading />;
  if (sel.devices.length === 0) return <Card><NoDevice /></Card>;
  return (
    <>
      <div className="page-head">
        <div><h2>VPN İzleme</h2><p className="muted">IPsec ve SSL-VPN bağlantılarının anlık durumu. Xenon VPN bağlantılarını başlatmaz, kesmez veya değiştirmez.</p></div>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>{sel.picker}<Hours hours={hours} set={setHours} /></div>
      </div>
      <DeviceSections selected={sel.selected} render={(d) => <MonVpnBody key={d.id} id={d.id} dev={d} hours={hours} />} />
    </>
  );
}

function MonVpnBody({ id, dev, hours }: { id: number; dev: Overview; hours: number }) {
  void dev;
  const st = useApi<StateResp>(id ? `/api/monitoring/${id}/state` : null, 30_000);
  const series = useApi<Series>(id ? `/api/monitoring/${id}/metrics?keys=vpn.ipsec.up,vpn.ssl.users&hours=${hours}&points=300` : null, 60_000);
  const opt = useMemo(() => series.data && lineOption(series.data, { 'vpn.ipsec.up': 'Açık IPsec tüneli', 'vpn.ssl.users': 'SSL-VPN kullanıcısı' }, hours, '', undefined, true), [series.data, hours]);

  const s = st.data?.state;
  const tunnels = s?.ipsec ?? [];
  const site = tunnels.filter((t) => !t.parent && t.remoteGateway && t.remoteGateway !== '0.0.0.0');
  const dial = tunnels.filter((t) => !site.includes(t));

  return (
    <>
      <Card title={`Site-to-site IPsec tünelleri (${site.filter((t) => t.up).length}/${site.length} açık)`}>
        {s?.unsupported?.ipsec ? <div className="error">IPsec tünel bilgisi alınamadı: {s.unsupported.ipsec} API kullanıcısının profilinde <b>VPN: Read</b> yetkisi olmalı.</div>
          : site.length === 0 ? <Empty text="Site-to-site tünel yok." /> : <TunnelTable rows={site} />}
      </Card>
      <Card title={`Uzak kullanıcı (dial-up) IPsec bağlantıları (${dial.length})`}>
        {s?.unsupported?.ipsec ? <Empty text="IPsec verisi alınamadı (yukarıya bakın)." /> : dial.length === 0 ? <Empty text="Şu an bağlı dial-up kullanıcı yok." /> : <TunnelTable rows={dial} showUser />}
      </Card>
      <Card title={`SSL-VPN kullanıcıları (${s?.sslVpn.length ?? 0})`}>
        {(s?.sslVpn.length ?? 0) === 0 ? <Empty text={s?.unsupported?.sslvpn ? `SSL-VPN verisi alınamadı: ${s.unsupported.sslvpn}` : 'Bağlı SSL-VPN kullanıcısı yok.'} /> : (
          <div className="table-wrap"><table className="logs">
            <thead><tr><th>Kullanıcı</th><th>Uzak IP</th><th>Giriş zamanı</th><th>Süre</th><th>Gelen</th><th>Giden</th></tr></thead>
            <tbody>{s!.sslVpn.map((u, i) => <tr key={i}><td>{u.user}</td><td className="mono">{u.remoteHost ?? '—'}</td><td>{u.loginTime ? dt(u.loginTime) : '—'}</td><td>{u.durationSeconds == null ? '—' : duration(u.durationSeconds)}</td><td>{bytes(u.rxBytes)}</td><td>{bytes(u.txBytes)}</td></tr>)}</tbody>
          </table></div>
        )}
      </Card>
      <Card title="VPN geçmişi">{opt ? <Chart option={opt} height={240} /> : <Loading />}</Card>
    </>
  );
}

function TunnelTable({ rows, showUser }: { rows: Tunnel[]; showUser?: boolean }) {
  return (
    <div className="table-wrap"><table className="logs">
      <thead><tr><th>Tünel</th>{showUser && <th>Kullanıcı</th>}<th>Uzak ağ geçidi</th><th>Durum</th><th>Seçiciler</th><th>Gelen</th><th>Giden</th><th>Bağlantı süresi</th><th>Sağlık</th></tr></thead>
      <tbody>{rows.map((t) => (
        <tr key={t.name}>
          <td><b>{t.name}</b>{t.parent ? <span className="muted small"> ({t.parent})</span> : null}</td>
          {showUser && <td>{t.user ?? '—'}</td>}
          <td className="mono">{t.remoteGateway ?? '—'}</td>
          <td><span className={`pill ${t.up ? 'good' : 'bad'}`}>{t.up ? 'Açık' : 'Kapalı'}</span></td>
          <td>{t.selectorsUp}/{t.selectorsTotal}</td>
          <td>{bytes(t.rxBytes)}</td><td>{bytes(t.txBytes)}</td>
          <td>{t.uptimeSeconds == null ? '—' : duration(t.uptimeSeconds)}</td>
          <td>{t.selectorsTotal === 0 ? '—' : t.selectorsUp === t.selectorsTotal ? 'Sağlıklı' : t.selectorsUp > 0 ? 'Kısmi' : 'Kapalı'}</td>
        </tr>
      ))}</tbody>
    </table></div>
  );
}
