import { useDeviceSelection } from '../../deviceSelection';
import { useMemo, useState } from 'react';
import { Card, Chart, Loading } from '../../components/all';
import { useApi } from '../../hooks';
import { ago, bps, bytes, num } from '../../format';
import { Hours, NoDevice, lineOption, type Series, DeviceSections, type Overview } from './common';

export interface Iface {
  name: string; alias?: string; ip?: string; role?: string; type?: string; adminUp?: boolean | null; link?: boolean | null; speedMbps?: number | null;
  rxBps?: number | null; txBps?: number | null; rxPps?: number | null; txPps?: number | null; rxBytes?: number | null; txBytes?: number | null;
  rxPackets?: number | null; txPackets?: number | null; rxErrors?: number | null; txErrors?: number | null; utilizationPercent?: number | null; lastChange?: string | null;
}
interface Sdwan { sla: string; member: string; status?: string; latencyMs?: number | null; jitterMs?: number | null; packetLossPercent?: number | null }
export interface StateResp { device: { id: number; name: string }; state: { interfaces: Iface[]; sdwan: Sdwan[]; ipsec: Tunnel[]; sslVpn: SslUser[]; unsupported: Record<string, string>; lastSuccess?: string; system?: { sessions?: number | null; sessionSetupRate?: number | null } } | null }
export interface Tunnel { name: string; remoteGateway?: string; type?: string; up: boolean; selectorsUp: number; selectorsTotal: number; rxBytes?: number | null; txBytes?: number | null; uptimeSeconds?: number | null; user?: string; parent?: string | null }
export interface SslUser { user: string; remoteHost?: string; loginTime?: string | null; durationSeconds?: number | null; rxBytes?: number | null; txBytes?: number | null }

export function WanLan() {
  const sel = useDeviceSelection();
  const [hours, setHours] = useState(24);
  if (!sel.devices) return <Loading />;
  if (sel.devices.length === 0) return <Card><NoDevice /></Card>;
  return (
    <>
      <div className="page-head">
        <div><h2>WAN / LAN</h2><p className="muted">Arayüz durumları ve trafik. Oranlar ardışık yoklamalardaki sayaç farkından hesaplanır.</p></div>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>{sel.picker}<Hours hours={hours} set={setHours} /></div>
      </div>
      <DeviceSections selected={sel.selected} render={(d) => <WanLanBody key={d.id} id={d.id} dev={d} hours={hours} />} />
    </>
  );
}

function WanLanBody({ id, dev, hours }: { id: number; dev: Overview; hours: number }) {
  void dev;
  const st = useApi<StateResp>(id ? `/api/monitoring/${id}/state` : null, 30_000);
  const ifs = st.data?.state?.interfaces ?? [];
  const wans = ifs.filter((i) => i.role === 'wan');
  const [sel, setSel] = useState<string | null>(null);
  const chosen = sel ?? ifs.find((i) => i.role === 'lan')?.name ?? ifs[0]?.name ?? null;

  const wanKeys = wans.flatMap((w) => [`if.${w.name}.rx_bps`, `if.${w.name}.tx_bps`]).join(',');
  const wanSeries = useApi<Series>(id && wanKeys ? `/api/monitoring/${id}/metrics?keys=${encodeURIComponent(wanKeys)}&hours=${hours}&points=300` : null, 60_000);
  const ifSeries = useApi<Series>(id && chosen ? `/api/monitoring/${id}/metrics?keys=${encodeURIComponent(`if.${chosen}.rx_bps,if.${chosen}.tx_bps`)}&hours=${hours}&points=300` : null, 60_000);
  const lossKeys = (st.data?.state?.sdwan ?? []).flatMap((m) => [`wan.${m.member}.latency`, `wan.${m.member}.loss`]).join(',');
  const loss = useApi<Series>(id && lossKeys ? `/api/monitoring/${id}/metrics?keys=${encodeURIComponent(lossKeys)}&hours=${hours}&points=300` : null, 60_000);

  const names = (s?: Series) => Object.fromEntries(Object.keys(s ?? {}).map((k) => [k, k.replace(/^if\./, '').replace('.rx_bps', ' indirme').replace('.tx_bps', ' yükleme').replace(/^wan\./, '').replace('.latency', ' gecikme (ms)').replace('.loss', ' kayıp (%)')]));
  const wanOpt = useMemo(() => wanSeries.data && lineOption(wanSeries.data, names(wanSeries.data), hours, '', bps), [wanSeries.data, hours]);
  const ifOpt = useMemo(() => ifSeries.data && lineOption(ifSeries.data, names(ifSeries.data), hours, '', bps), [ifSeries.data, hours]);
  const lossOpt = useMemo(() => loss.data && lineOption(loss.data, names(loss.data), hours), [loss.data, hours]);


  return (
    <>

      <Card title="WAN bağlantıları">
        {wans.length === 0 ? <div className="empty">WAN rolünde arayüz bulunamadı (FortiGate'te arayüz rolünü "WAN" olarak ayarlayın).</div> : (
          <div className="wan-cards">
            {wans.map((w) => {
              const sd = st.data?.state?.sdwan.filter((m) => m.member === w.name) ?? [];
              return (
                <div key={w.name} className={`wan-card ${w.link === false ? 'down' : w.link ? 'up' : ''}`}>
                  <div className="device-head"><b>{w.name}{w.alias ? ` (${w.alias})` : ''}</b><span className={`pill ${w.link ? 'good' : w.link === false ? 'bad' : ''}`}>{w.link ? 'Bağlı' : w.link === false ? 'KOPUK' : '?'}</span></div>
                  <div className="small muted mono">{w.ip ?? 'IP yok'} · {w.speedMbps ? `${w.speedMbps} Mbps` : 'hız yok'}</div>
                  <div className="kv-grid">
                    <div><span className="muted small">İndirme</span><b>{bps(w.rxBps)}</b></div>
                    <div><span className="muted small">Yükleme</span><b>{bps(w.txBps)}</b></div>
                    <div><span className="muted small">Kullanım</span><b>{w.utilizationPercent == null ? '—' : `%${w.utilizationPercent}`}</b></div>
                    {sd.map((m) => (
                      <div key={m.sla}><span className="muted small">SD-WAN "{m.sla}"</span><b>{m.latencyMs == null ? '—' : `${m.latencyMs.toFixed(1)} ms`} · kayıp {m.packetLossPercent == null ? '—' : `%${m.packetLossPercent}`}</b></div>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </Card>

      {wans.length > 0 && <Card title={wans.length > 1 ? 'WAN hatları karşılaştırması' : 'WAN trafiği'}>{wanOpt ? <Chart option={wanOpt} height={280} /> : <Loading />}</Card>}
      {lossKeys && <Card title="SD-WAN gecikme ve paket kaybı">{lossOpt ? <Chart option={lossOpt} height={240} /> : <Loading />}</Card>}

      <Card title="Tüm arayüzler">
        <div className="table-wrap">
          <table className="logs">
            <thead><tr><th>Arayüz</th><th>Rol</th><th>IP</th><th>Yönetim</th><th>Link</th><th>Hız</th><th>Gelen</th><th>Giden</th><th>Gelen paket/sn</th><th>Giden paket/sn</th><th>Toplam gelen</th><th>Toplam giden</th><th>Hata (rx/tx)</th><th>Kullanım</th><th>Son değişim</th></tr></thead>
            <tbody>
              {ifs.map((i) => (
                <tr key={i.name} className={`clickable ${chosen === i.name ? 'sel' : ''}`} onClick={() => setSel(i.name)}>
                  <td><b>{i.name}</b>{i.alias ? <span className="muted"> ({i.alias})</span> : null}</td>
                  <td>{i.role ?? '—'}</td><td className="mono">{i.ip ?? '—'}</td>
                  <td>{i.adminUp == null ? '—' : i.adminUp ? 'açık' : 'kapalı'}</td>
                  <td>{i.link == null ? '—' : <span className={`pill ${i.link ? 'good' : 'bad'}`}>{i.link ? 'up' : 'down'}</span>}</td>
                  <td>{i.speedMbps ? `${i.speedMbps} Mbps` : '—'}</td>
                  <td>{bps(i.rxBps)}</td><td>{bps(i.txBps)}</td>
                  <td>{i.rxPps == null ? '—' : num(Math.round(i.rxPps))}</td><td>{i.txPps == null ? '—' : num(Math.round(i.txPps))}</td>
                  <td>{bytes(i.rxBytes)}</td><td>{bytes(i.txBytes)}</td>
                  <td className={(i.rxErrors ?? 0) + (i.txErrors ?? 0) > 0 ? 'warn-text' : ''}>{num(i.rxErrors)} / {num(i.txErrors)}</td>
                  <td>{i.utilizationPercent == null ? '—' : `%${i.utilizationPercent}`}</td>
                  <td>{i.lastChange ? ago(i.lastChange) : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="muted small">Paket kaybı yalnızca SD-WAN sağlık kontrolü tanımlıysa FortiGate tarafından sağlanır. Satıra tıklayınca aşağıda o arayüzün grafiği gösterilir.</p>
      </Card>

      {chosen && <Card title={`Arayüz trafiği: ${chosen}`}>{ifOpt ? <Chart option={ifOpt} height={260} /> : <Loading />}</Card>}
    </>
  );
}
