import { useMemo } from 'react';
import { useApi } from '../../hooks';
import { Card, Chart, Empty, ErrorBox, Loading } from '../../components/all';
import { TYPE_ICON, TYPE_LABEL } from './Monitors';

interface Node { id: string; name: string; type: string; status: string; detail?: string; host?: string; group?: string | null }
interface Edge { source: string; target: string; kind: 'vpn' | 'link'; label?: string | null; up: boolean }

const COLOR: Record<string, string> = { up: '#10b981', down: '#f43f5e', unknown: '#94a3b8', disabled: '#64748b' };

export function Topology({ nav }: { nav: (p: string, params?: Record<string, string>) => void }) {
  const { data, error } = useApi<{ nodes: Node[]; edges: Edge[] }>('/api/noc/topology', 20_000);
  const option = useMemo(() => {
    if (!data) return null;
    const dark = document.documentElement.dataset.theme !== 'light';
    const groups = Array.from(new Set(data.nodes.map((n) => (n.type === 'fortigate' ? 'FortiGate' : n.group ?? 'Grupsuz'))));
    return {
      tooltip: {
        formatter: (p: { dataType: string; data: Node & Edge }) => {
          const esc = (s?: string | null) => (s ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
          if (p.dataType === 'edge') return p.data.kind === 'vpn' ? `VPN: ${esc(p.data.label)} (${p.data.up ? 'açık' : 'kapalı'})` : '';
          const n = p.data;
          return `<b>${esc(n.name)}</b><br/>${esc(TYPE_LABEL[n.type] ?? n.type)}<br/>${esc(n.detail)}<br/>Durum: ${n.status === 'up' ? 'çalışıyor' : n.status === 'down' ? 'ERİŞİLEMİYOR' : n.status === 'disabled' ? 'izlenmiyor' : 'bekleniyor'}`;
        },
      },
      legend: { show: false },
      series: [{
        type: 'graph', layout: 'force', roam: true, draggable: true, top: 20,
        force: { repulsion: 420, edgeLength: [90, 160], gravity: 0.08 },
        categories: groups.map((g) => ({ name: g })),
        label: { show: true, position: 'bottom', fontSize: 12, color: dark ? '#e2e8f0' : '#0f172a', formatter: (p: { data: Node }) => `${TYPE_ICON[p.data.type] ?? ''} ${p.data.name}` },
        edgeLabel: { show: true, fontSize: 11, formatter: (p: { data: Edge }) => (p.data.kind === 'vpn' ? `🔒 ${p.data.label ?? ''}` : '') },
        data: data.nodes.map((n) => ({
          ...n, category: groups.indexOf(n.type === 'fortigate' ? 'FortiGate' : n.group ?? 'Grupsuz'),
          symbol: n.type === 'fortigate' ? 'roundRect' : 'circle',
          symbolSize: n.type === 'fortigate' ? 46 : ['switch', 'router', 'nvr', 'server'].includes(n.type) ? 30 : 20,
          itemStyle: { color: COLOR[n.status] ?? COLOR.unknown, borderColor: n.type === 'fortigate' ? '#e11d48' : 'transparent', borderWidth: 3 },
        })),
        links: data.edges.map((e) => ({
          ...e, lineStyle: { color: e.up ? (e.kind === 'vpn' ? '#22d3ee' : '#64748b') : '#f43f5e', width: e.kind === 'vpn' ? 3 : 1.5, type: e.up ? 'solid' : 'dashed', curveness: e.kind === 'vpn' ? 0.15 : 0 },
        })),
      }],
    };
  }, [data]);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const down = data.nodes.filter((n) => n.status === 'down');
  return (
    <>
      <div className="page-head">
        <div>
          <h2>Topoloji</h2>
          <p className="muted">FortiGate'ler, aralarındaki site-to-site VPN tünelleri ve izlenen cihazların bağlantı ağacı (Cihaz İzleme'de "bağlı olduğu cihaz" alanından). Yeşil: çalışıyor, kırmızı: erişilemiyor. Düğümleri sürükleyebilir, yakınlaştırabilirsiniz.</p>
        </div>
      </div>
      {down.length > 0 && <div className="warn-box" style={{ marginBottom: 12 }}>Erişilemeyen: {down.map((d) => d.name).join(', ')}</div>}
      <div className="topo-legend muted small">
        <span><i className="sdot s-up" /> çalışıyor</span><span><i className="sdot s-down" /> erişilemiyor</span><span><i className="sdot" /> bekleniyor</span>
        <span>▢ kırmızı çerçeveli kare: FortiGate</span><span style={{ color: '#22d3ee' }}>━ site-to-site VPN</span><span>─ bağlantı (üst cihaz)</span>
      </div>
      <Card>
        {data.nodes.length === 0 ? <Empty text="Henüz FortiGate veya izlenen cihaz yok." /> : option && (
          <Chart option={option} height={620} onClick={(id) => {
            if (id.startsWith('mon:')) nav('monitors', { id: id.slice(4) });
            else if (id.startsWith('fg:')) nav('devices');
          }} />
        )}
      </Card>
    </>
  );
}
