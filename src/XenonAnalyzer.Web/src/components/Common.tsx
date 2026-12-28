import type { ReactNode } from 'react';
import type { LogRow, TopItem } from '../api';
import { dt, num, KIND_LABELS, CATEGORY_LABELS, IMPORTANCE_LABELS } from '../format';

export function Card({ title, children, actions, className }: { title?: ReactNode; children: ReactNode; actions?: ReactNode; className?: string }) {
  return (
    <section className={`card ${className ?? ''}`}>
      {(title || actions) && (
        <header className="card-head">
          <h3>{title}</h3>
          <div>{actions}</div>
        </header>
      )}
      {children}
    </section>
  );
}

export function Stat({ label, value, tone, onClick }: { label: string; value: number | undefined; tone?: 'danger' | 'warn' | 'ok' | 'info'; onClick?: () => void }) {
  return (
    <button className={`stat ${tone ?? ''} ${onClick ? 'clickable' : ''}`} onClick={onClick} type="button">
      <span className="stat-value">{num(value)}</span>
      <span className="stat-label">{label}</span>
    </button>
  );
}

export function TopList({ items, keyLabel, onSelect, extraLabel }: { items: TopItem[]; keyLabel: string; extraLabel?: string; onSelect?: (key: string) => void }) {
  const max = Math.max(1, ...items.map((i) => i.count));
  if (items.length === 0) return <Empty />;
  return (
    <table className="top">
      <thead>
        <tr>
          <th>{keyLabel}</th>
          {extraLabel && <th>{extraLabel}</th>}
          <th className="right">Sayı</th>
        </tr>
      </thead>
      <tbody>
        {items.map((i) => (
          <tr key={i.key} onClick={() => onSelect?.(i.key)} className={onSelect ? 'clickable' : ''}>
            <td className="mono" title={i.key}>{i.key}</td>
            {extraLabel && <td>{i.extra ?? '—'}</td>}
            <td className="right">
              <div className="bar" style={{ width: `${(i.count / max) * 100}%` }} />
              <span>{num(i.count)}</span>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function Empty({ text = 'Bu aralıkta kayıt yok.' }: { text?: string }) {
  return <div className="empty">{text}</div>;
}

export function Loading() {
  return <div className="empty">Yükleniyor…</div>;
}

export function ErrorBox({ error }: { error: unknown }) {
  return <div className="error">{error instanceof Error ? error.message : String(error)}</div>;
}

export type Column = { key: keyof LogRow | 'summary' | 'importance'; label: string; className?: string };

export const DEFAULT_COLUMNS: Column[] = [
  { key: 'ts', label: 'Zaman' },
  { key: 'eventKind', label: 'Olay' },
  { key: 'srcIp', label: 'Kaynak', className: 'mono' },
  { key: 'srcCountry', label: 'Ülke' },
  { key: 'dstIp', label: 'Hedef', className: 'mono' },
  { key: 'user', label: 'Kullanıcı' },
  { key: 'summary', label: 'Ayrıntı' },
];

export function summary(r: LogRow): string {
  return r.attack || r.virus || (r.hostname && r.catDesc ? `${r.hostname} (${r.catDesc})` : r.hostname) || r.logDesc || r.msg || r.service || '';
}

function cell(r: LogRow, c: Column): ReactNode {
  switch (c.key) {
    case 'ts':
      return dt(r.ts);
    case 'eventKind':
      return r.eventKind === 'None' ? <span className="muted">{CATEGORY_LABELS[r.category] ?? r.category}</span> : <span className={`pill k-${r.eventKind}`}>{KIND_LABELS[r.eventKind] ?? r.eventKind}</span>;
    case 'srcIp':
      return r.srcIp ?? r.remIp ?? '—';
    case 'dstIp':
      return r.dstIp ? `${r.dstIp}${r.dstPort ? ':' + r.dstPort : ''}` : '—';
    case 'severity':
      return r.severity ? <span className={`sev sev-${r.severity}`}>{r.severity.toLocaleUpperCase('en-US')}</span> : '—';
    case 'summary':
      return summary(r);
    case 'user':
      return r.user ? r.user : r.srcName ? <span title="Kullanıcı adı yok; FortiGate'in tanıdığı bilgisayar adı">{r.srcName} <span className="muted small">(PC)</span></span> : '—';
    case 'importance':
      return r.importance ? <span className={`imp imp-${r.importance}`}>{IMPORTANCE_LABELS[r.importance] ?? r.importance}</span> : '—';
    default: {
      const v = r[c.key as keyof LogRow];
      return v == null || v === '' ? '—' : String(v);
    }
  }
}

export function LogTable({ rows, columns = DEFAULT_COLUMNS, onRowClick, onIpClick }: { rows: LogRow[]; columns?: Column[]; onRowClick?: (r: LogRow) => void; onIpClick?: (ip: string) => void }) {
  if (rows.length === 0) return <Empty />;
  return (
    <div className="table-wrap">
      <table className="logs">
        <thead>
          <tr>{columns.map((c) => <th key={c.key}>{c.label}</th>)}</tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.id} onClick={() => onRowClick?.(r)} className={onRowClick ? 'clickable' : ''}>
              {columns.map((c) => (
                <td key={c.key} className={c.className}>
                  {c.key === 'srcIp' && onIpClick && (r.srcIp || r.remIp) ? (
                    <a onClick={(e) => { e.stopPropagation(); onIpClick((r.srcIp || r.remIp)!); }}>{cell(r, c)}</a>
                  ) : (
                    cell(r, c)
                  )}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function RangePicker({ hours, onChange }: { hours: number; onChange: (h: number) => void }) {
  const opts: [number, string][] = [[1, '1 sa'], [6, '6 sa'], [24, '24 sa'], [168, '7 gün'], [720, '30 gün']];
  return (
    <div className="seg">
      {opts.map(([h, l]) => (
        <button key={h} className={h === hours ? 'on' : ''} onClick={() => onChange(h)} type="button">{l}</button>
      ))}
    </div>
  );
}

export function Drawer({ row, onClose }: { row: LogRow | null; onClose: () => void }) {
  if (!row) return null;
  const fields = row.fields ?? {};
  return (
    <div className="drawer-bg" onClick={onClose}>
      <aside className="drawer" onClick={(e) => e.stopPropagation()}>
        <header className="card-head">
          <h3>Log ayrıntısı</h3>
          <button className="btn ghost" onClick={onClose} type="button">Kapat ✕</button>
        </header>
        <p className="muted">{dt(row.ts)} · {CATEGORY_LABELS[row.category] ?? row.category} · {KIND_LABELS[row.eventKind] ?? row.eventKind}</p>
        <table className="kv">
          <tbody>
            {Object.keys(fields).length === 0 && <tr><td colSpan={2} className="muted">Alan bilgisi yükleniyor…</td></tr>}
            {Object.entries(fields).map(([k, v]) => (
              <tr key={k}><th>{k}</th><td className="mono">{v}</td></tr>
            ))}
          </tbody>
        </table>
      </aside>
    </div>
  );
}
