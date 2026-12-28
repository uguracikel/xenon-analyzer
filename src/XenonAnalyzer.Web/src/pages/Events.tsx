import { useEffect, useMemo, useState } from 'react';
import { api, qs, type LogPage, type LogRow, type TopItem } from '../api';
import { useApi } from '../hooks';
import { Card, Drawer, ErrorBox, Loading, LogTable, RangePicker, TopList, type Column } from '../components/all';
import { num, KIND_LABELS, CATEGORY_LABELS } from '../format';
import type { Nav, NavParams } from '../App';
import { useDeviceSelection } from '../deviceSelection';
import { Board } from '../components/Board';

export interface EventsConfig {
  title: string;
  description?: string;
  kind?: string;
  category?: string;
  columns?: Column[];
  tops?: { field: string; label: string; extraLabel?: string }[];
  showFilters?: boolean;
}

/** Olay listesi sayfası: üstte "en çok" tabloları, altta filtrelenebilir log tablosu. */
export function Events({ config, params, nav }: { config: EventsConfig; params: NavParams; nav: Nav }) {
  const [hours, setHours] = useState(Number(params.hours ?? 24));
  const [page, setPage] = useState(1);
  const [filters, setFilters] = useState({
    q: params.q ?? '',
    srcIp: params.ip ?? params.srcIp ?? '',
    country: params.country ?? '',
    user: params.user ?? '',
    dstPort: params.dstPort ?? '',
    kind: params.kind ?? config.kind ?? '',
    category: params.category ?? config.category ?? '',
    field: params.field ?? '',
    value: params.value ?? '',
  });
  const sel = useDeviceSelection();
  const [draft, setDraft] = useState(filters);
  const [selected, setSelected] = useState<LogRow | null>(null);

  useEffect(() => {
    // sayfa veya parametre değiştiğinde filtreleri sıfırla
    const f = {
      q: params.q ?? '', srcIp: params.ip ?? params.srcIp ?? '', country: params.country ?? '', user: params.user ?? '',
      dstPort: params.dstPort ?? '', kind: params.kind ?? config.kind ?? '', category: params.category ?? config.category ?? '',
      field: params.field ?? '', value: params.value ?? '',
    };
    setFilters(f);
    setDraft(f);
    setPage(1);
    if (params.hours) setHours(Number(params.hours));
  }, [config, params]);

  const query = qs({ hours, ...filters, device: sel.logDevices, page, pageSize: 100 });
  const { data, error, loading } = useApi<LogPage>(`/api/logs${query}`, 30_000);

  async function openRow(r: LogRow) {
    setSelected(r);
    try {
      setSelected(await api.get<LogRow>(`/api/logs/${r.id}`));
    } catch {
      /* ayrıntı alınamazsa satır bilgisi kalır */
    }
  }

  const apply = () => { setFilters(draft); setPage(1); };
  const totalPages = data ? Math.max(1, Math.ceil(Math.min(data.total, 100_000) / 100)) : 1;

  return (
    <>
      <div className="page-head">
        <div>
          <h2>{config.title}</h2>
          {config.description && <p className="muted">{config.description}</p>}
        </div>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
          {sel.picker}
          <RangePicker hours={hours} onChange={(h) => { setHours(h); setPage(1); }} />
        </div>
      </div>
      {filters.field && (
        <div className="filter-chips">
          <span className="chip">{config.tops?.find((t) => t.field === filters.field)?.label ?? filters.field}: <b>{filters.value}</b>
            <a onClick={() => { const n = { ...filters, field: '', value: '' }; setFilters(n); setDraft(n); setPage(1); }} title="Filtreyi kaldır"> ✕</a></span>
        </div>
      )}

      {config.tops && config.tops.length > 0 && (
        <Board id={'tops-' + config.title} items={config.tops.map((t) => ({ key: t.field, node: (
            <TopCard key={t.field} field={t.field} label={t.label} extraLabel={t.extraLabel} hours={hours} filters={filters} device={sel.logDevices} nav={nav} onPick={(v) => {
              const next = { ...filters };
              if (t.field === 'srcip' || t.field === 'remip') next.srcIp = v;
              else if (t.field === 'srccountry') next.country = v;
              else if (t.field === 'user') next.user = v;
              else if (t.field === 'dstport') next.dstPort = v;
              else { next.field = t.field; next.value = v; }
              setFilters(next); setDraft(next); setPage(1);
            }} />
          ) }))} />
      )}

      <Card
        title={<>Kayıtlar {data && <span className="muted small">({num(data.total)}{data.total >= 100_000 ? '+' : ''})</span>}</>}
        actions={loading ? <span className="muted small">yenileniyor…</span> : null}
      >
        {config.showFilters !== false && (
          <form className="filters" onSubmit={(e) => { e.preventDefault(); apply(); }}>
            <input placeholder="Metin ara (saldırı, mesaj, site…)" value={draft.q} onChange={(e) => setDraft({ ...draft, q: e.target.value })} />
            <input placeholder="Kaynak IP" value={draft.srcIp} onChange={(e) => setDraft({ ...draft, srcIp: e.target.value })} />
            <input placeholder="Ülke" value={draft.country} onChange={(e) => setDraft({ ...draft, country: e.target.value })} />
            <input placeholder="Kullanıcı" value={draft.user} onChange={(e) => setDraft({ ...draft, user: e.target.value })} />
            <input placeholder="Hedef port" value={draft.dstPort} onChange={(e) => setDraft({ ...draft, dstPort: e.target.value.replace(/\D/g, '') })} style={{ maxWidth: 110 }} />
            {!config.kind && (
              <select value={draft.kind} onChange={(e) => setDraft({ ...draft, kind: e.target.value })}>
                <option value="">Tüm olaylar</option>
                {Object.entries(KIND_LABELS).filter(([k]) => k !== 'None').map(([k, l]) => <option key={k} value={k}>{l}</option>)}
              </select>
            )}
            {!config.category && !config.kind && (
              <select value={draft.category} onChange={(e) => setDraft({ ...draft, category: e.target.value })}>
                <option value="">Tüm kategoriler</option>
                {Object.entries(CATEGORY_LABELS).map(([k, l]) => <option key={k} value={k}>{l}</option>)}
              </select>
            )}
            <button className="btn primary" type="submit">Filtrele</button>
            <button className="btn ghost" type="button" onClick={() => { const f = { q: '', srcIp: '', country: '', user: '', dstPort: '', kind: config.kind ?? '', category: config.category ?? '', field: '', value: '' }; setDraft(f); setFilters(f); setPage(1); }}>Temizle</button>
            <a className="btn ghost" href={`/api/logs${qs({ hours, ...filters, page: 1, pageSize: 1000 })}`} target="_blank" rel="noreferrer">JSON</a>
          </form>
        )}

        {error ? <ErrorBox error={error} /> : !data ? <Loading /> : (
          <>
            <LogTable rows={data.rows} columns={config.columns} onRowClick={openRow} onIpClick={(ip) => nav('ip', { ip, hours: String(hours) })} />
            <div className="pager">
              <button className="btn ghost" disabled={page <= 1} onClick={() => setPage(page - 1)} type="button">‹ Önceki</button>
              <span className="muted">Sayfa {page} / {totalPages}</span>
              <button className="btn ghost" disabled={page >= totalPages} onClick={() => setPage(page + 1)} type="button">Sonraki ›</button>
            </div>
          </>
        )}
      </Card>
      <Drawer row={selected} onClose={() => setSelected(null)} />
    </>
  );
}

function TopCard({ field, label, extraLabel, hours, filters, device, onPick }: { field: string; label: string; extraLabel?: string; hours: number; filters: Record<string, string>; device?: string; nav: Nav; onPick: (v: string) => void }) {
  const url = useMemo(() => `/api/top/${field}${qs({ hours, kind: filters.kind, category: filters.category, srcIp: filters.srcIp, country: filters.country, user: filters.user, dstPort: filters.dstPort, q: filters.q, field: filters.field, value: filters.value, device, limit: 10 })}`, [field, hours, filters, device]);
  const { data } = useApi<TopItem[]>(url, 30_000);
  return (
    <Card title={`En çok: ${label}`}>
      {data ? <TopList items={data} keyLabel={label} extraLabel={extraLabel} onSelect={onPick} /> : <Loading />}
    </Card>
  );
}
