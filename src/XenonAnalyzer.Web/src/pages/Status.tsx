import type { Status as S } from '../api';
import { useApi } from '../hooks';
import { Card, ErrorBox, Loading } from '../components/all';
import { ago, bytes, duration, num } from '../format';

export function Status() {
  const { data, error } = useApi<S>('/api/status', 5_000);
  const setup = useApi<string>('/api/fortigate-setup');
  const errors = useApi<{ received: string; source: string; error: string; text: string }[]>('/api/parse-errors?limit=20', 30_000);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const i = data.ingest;

  return (
    <>
      <div className="page-head"><h2>Sistem Durumu</h2></div>

      {data.syslog.allowAll && (
        <div className="warn-box">
          ⚠️ Syslog izin listesi boş: her kaynaktan gelen log kabul ediliyor. <code>config.json</code> dosyasında <code>Xenon:Syslog:AllowedSources</code> altına FortiGate IP adreslerini ekleyip servisi yeniden başlatın.
        </div>
      )}

      <div className="grid3">
        <Card title="Servis">
          <table className="kv"><tbody>
            <tr><th>Sürüm</th><td>{data.version}</td></tr>
            <tr><th>Çalışma süresi</th><td>{duration(data.uptimeSeconds)}</td></tr>
            <tr><th>Bellek</th><td>{num(data.memoryMb)} MB</td></tr>
            <tr><th>Veritabanı</th><td>{bytes(data.databaseBytes)}</td></tr>
            <tr><th>Boş disk</th><td>{bytes(data.freeDiskBytes)}</td></tr>
            <tr><th>Veri klasörü</th><td className="mono small">{data.dataDirectory}</td></tr>
          </tbody></table>
        </Card>
        <Card title="Log alma">
          <table className="kv"><tbody>
            <tr><th>Alınan</th><td>{num(i.received)}</td></tr>
            <tr><th>Yazılan</th><td>{num(i.written)}</td></tr>
            <tr><th>Ayrıştırma hatası</th><td className={i.parseErrors ? 'warn-text' : ''}>{num(i.parseErrors)}</td></tr>
            <tr><th>Kuyruk dolu (kayıp)</th><td className={i.queueDropped ? 'danger-text' : ''}>{num(i.queueDropped)}</td></tr>
            <tr><th>İzinsiz kaynak</th><td>{num(i.rejectedSource)}</td></tr>
            <tr><th>Yazma hatası</th><td className={i.writeErrors ? 'danger-text' : ''}>{num(i.writeErrors)}</td></tr>
          </tbody></table>
        </Card>
        <Card title="Syslog dinleme">
          <table className="kv"><tbody>
            <tr><th>UDP</th><td>{data.syslog.udpPort ?? 'kapalı'}</td></tr>
            <tr><th>TCP</th><td>{data.syslog.tcpPorts?.join(', ') || 'kapalı'}</td></tr>
            <tr><th>Aktif TCP bağlantısı</th><td>{data.syslog.activeTcp}</td></tr>
            <tr><th>İzinli kaynaklar</th><td>{data.syslog.allowAll ? 'hepsi' : data.syslog.allowedSources.join(', ')}</td></tr>
          </tbody></table>
        </Card>
      </div>

      <Card title="Cihazlar">
        {data.devices.length === 0 ? <div className="empty">Henüz log gelmedi. Aşağıdaki komutlarla FortiGate'te syslog'u açın.</div> : (
          <table className="logs"><thead><tr><th>Kaynak IP</th><th>Log sayısı</th><th>Son log</th><th>Durum</th></tr></thead>
            <tbody>{data.devices.map((d) => {
              const stale = Date.now() - new Date(d.lastSeen).getTime() > 5 * 60_000;
              return <tr key={d.ip}><td className="mono">{d.ip}</td><td>{num(d.count)}</td><td>{ago(d.lastSeen)}</td><td><span className={`pill ${stale ? 'bad' : 'good'}`}>{stale ? '5 dk+ log yok' : 'Aktif'}</span></td></tr>;
            })}</tbody>
          </table>
        )}
      </Card>

      <Card title="FortiGate syslog ayarı" actions={<button className="btn ghost" type="button" onClick={() => navigator.clipboard?.writeText(setup.data ?? '')}>Kopyala</button>}>
        <p className="muted">FortiGate CLI'da (sağ üstteki &gt;_ simgesi) aşağıdaki komutları çalıştırın. Sunucu IP'si otomatik dolduruldu; farklıysa düzeltin.</p>
        <pre className="code">{setup.data ?? '…'}</pre>
      </Card>

      {errors.data && errors.data.length > 0 && (
        <Card title="Son ayrıştırma hataları">
          <table className="logs"><thead><tr><th>Zaman</th><th>Kaynak</th><th>Hata</th><th>Satır</th></tr></thead>
            <tbody>{errors.data.map((e, n) => <tr key={n}><td>{ago(e.received)}</td><td className="mono">{e.source}</td><td>{e.error}</td><td className="mono small">{e.text?.slice(0, 200)}</td></tr>)}</tbody>
          </table>
        </Card>
      )}
    </>
  );
}
