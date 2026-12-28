import { useEffect, useRef, useState } from 'react';
import { useApi } from './hooks';
import type { Overview } from './pages/monitoring/common';

/**
 * Tüm sayfalarda ortak cihaz seçimi. Boş liste = tüm cihazlar.
 * Seçim tarayıcıda saklanır ve açık sayfalar arasında eşitlenir.
 */
const KEY = 'xenon.devices';
const EVENT = 'xenon-devices';

function read(): number[] {
  try {
    const v = JSON.parse(localStorage.getItem(KEY) ?? '[]');
    return Array.isArray(v) ? v.filter((x) => typeof x === 'number') : [];
  } catch { return []; }
}

function write(ids: number[]) {
  try { localStorage.setItem(KEY, JSON.stringify(ids)); } catch { /* yok */ }
  window.dispatchEvent(new Event(EVENT));
}

export interface DeviceSelection {
  /** Kayıtlı tüm cihazlar (yüklenene kadar null). */
  devices: Overview[] | null;
  /** Seçili cihazlar; hiçbiri seçilmemişse hepsi. */
  selected: Overview[];
  /** Kullanıcı bir alt küme seçtiyse true (log sorgularına cihaz filtresi eklenir). */
  filtered: boolean;
  /** Log sorguları için "device" parametresi (syslog kaynak IP'leri ve cihaz adları), filtre yoksa undefined. */
  logDevices?: string;
  picker: React.ReactNode;
}

export function useDeviceSelection(): DeviceSelection {
  const { data } = useApi<Overview[]>('/api/monitoring/overview', 30_000);
  const [ids, setIds] = useState<number[]>(read);
  useEffect(() => {
    const on = () => setIds(read());
    window.addEventListener(EVENT, on);
    window.addEventListener('storage', on);
    return () => { window.removeEventListener(EVENT, on); window.removeEventListener('storage', on); };
  }, []);

  const valid = data ? ids.filter((id) => data.some((d) => d.id === id)) : ids;
  const filtered = !!data && valid.length > 0 && valid.length < data.length;
  const selected = data ? (filtered ? data.filter((d) => valid.includes(d.id)) : data) : [];
  const logDevices = filtered
    ? Array.from(new Set(selected.flatMap((d) => [d.syslogSource || d.host, d.hostname].filter(Boolean) as string[]))).join(',')
    : undefined;

  const picker = data && data.length > 1 ? <DevicePicker devices={data} ids={filtered ? valid : []} /> :
    data && data.length === 1 ? <span className="muted small">{data[0].name}</span> : null;
  return { devices: data, selected, filtered, logDevices, picker };
}

function DevicePicker({ devices, ids }: { devices: Overview[]; ids: number[] }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => { if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false); };
    document.addEventListener('mousedown', close);
    return () => document.removeEventListener('mousedown', close);
  }, [open]);

  const all = ids.length === 0;
  const label = all ? `Tüm cihazlar (${devices.length})`
    : ids.length === 1 ? devices.find((d) => d.id === ids[0])?.name ?? '1 cihaz'
    : `${ids.length} cihaz seçili`;
  const toggle = (id: number) => {
    const cur = all ? devices.map((d) => d.id) : ids;
    const next = cur.includes(id) ? cur.filter((x) => x !== id) : [...cur, id];
    write(next.length === 0 || next.length === devices.length ? [] : next);
  };

  return (
    <div className="dev-picker" ref={ref}>
      <button className="btn ghost" type="button" onClick={() => setOpen(!open)}>🛡 {label} ▾</button>
      {open && (
        <div className="dev-menu">
          <label className="check"><input type="checkbox" checked={all} onChange={() => write([])} /> <b>Tüm cihazlar</b></label>
          <div className="dev-sep" />
          {devices.map((d) => (
            <div key={d.id} className="dev-row">
              <label className="check"><input type="checkbox" checked={all || ids.includes(d.id)} onChange={() => toggle(d.id)} /> {d.name} <span className="muted small">{d.host}</span></label>
              <a className="small" onClick={() => { write([d.id]); setOpen(false); }}>yalnız bu</a>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
