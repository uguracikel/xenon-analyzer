import { useEffect, useRef, useState, type ReactNode } from 'react';

/**
 * Taşınabilir ve boyutlandırılabilir kart ızgarası.
 * Kartlar tutamaçtan (⠿) sürüklenerek yer değiştirir, ⤢ ile genişlik değişir (1/3, 2/3, tam satır).
 * Yerleşim tarayıcıda sayfa bazında saklanır.
 */
export interface BoardItem { key: string; node: ReactNode; size?: Size }
type Size = 1 | 2 | 3;
interface Layout { order: string[]; sizes: Record<string, Size> }

const SIZE_LABEL: Record<Size, string> = { 1: 'Normal', 2: 'Geniş', 3: 'Tam satır' };

function load(id: string): Layout | null {
  try { return JSON.parse(localStorage.getItem('xenon.board.' + id) ?? 'null'); } catch { return null; }
}
function save(id: string, l: Layout | null) {
  try {
    if (l) localStorage.setItem('xenon.board.' + id, JSON.stringify(l));
    else localStorage.removeItem('xenon.board.' + id);
  } catch { /* yok */ }
}

export function Board({ id, items }: { id: string; items: BoardItem[] }) {
  const [layout, setLayout] = useState<Layout | null>(() => load(id));
  const [dragging, setDraggingState] = useState<string | null>(null);
  // Olaylar arka arkaya gelir; durum güncellemesini beklemeden okunabilsin diye ref de tutulur
  const dragRef = useRef<string | null>(null);
  const setDragging = (k: string | null) => { dragRef.current = k; setDraggingState(k); };
  const [over, setOver] = useState<string | null>(null);
  useEffect(() => { setLayout(load(id)); }, [id]);

  const keys = items.map((i) => i.key);
  // Kayıtlı sıra + sonradan eklenen kartlar
  const order = [...(layout?.order ?? []).filter((k) => keys.includes(k)), ...keys.filter((k) => !(layout?.order ?? []).includes(k))];
  const sizeOf = (it: BoardItem): Size => layout?.sizes[it.key] ?? it.size ?? 1;
  const update = (l: Layout) => { setLayout(l); save(id, l); };

  const move = (from: string, to: string) => {
    if (from === to) return;
    const next = order.filter((k) => k !== from);
    next.splice(next.indexOf(to), 0, from);
    update({ order: next, sizes: layout?.sizes ?? {} });
  };
  const cycle = (it: BoardItem) => {
    const cur = sizeOf(it);
    const nextSize = (cur === 3 ? 1 : cur + 1) as Size;
    update({ order, sizes: { ...(layout?.sizes ?? {}), [it.key]: nextSize } });
  };

  return (
    <div className="board-wrap">
      {layout && (
        <div className="board-reset">
          <a onClick={() => { save(id, null); setLayout(null); }}>Kart yerleşimini sıfırla</a>
        </div>
      )}
      <div className="board">
        {order.map((k) => {
          const it = items.find((i) => i.key === k)!;
          const size = sizeOf(it);
          return (
            <div
              key={k}
              className={`board-item span-${size}${dragging === k ? ' dragging' : ''}${over === k && dragging && dragging !== k ? ' drop' : ''}`}
              onDragEnd={() => { setDragging(null); setOver(null); }}
              onDragOver={(e) => { if (dragRef.current) { e.preventDefault(); e.dataTransfer.dropEffect = 'move'; setOver(k); } }}
              onDragLeave={() => setOver((o) => (o === k ? null : o))}
              onDrop={(e) => { e.preventDefault(); const from = dragRef.current ?? e.dataTransfer.getData('text/plain'); if (from) move(from, k); setDragging(null); setOver(null); }}
            >
              <div className="board-tools">
                <button type="button" className="board-btn" title={`Boyut: ${SIZE_LABEL[size]} (değiştirmek için tıklayın)`} onClick={() => cycle(it)}>⤢</button>
                <span
                  className="board-btn handle"
                  title="Sürükleyerek taşıyın"
                  draggable
                  onDragStart={(e) => {
                    setDragging(k);
                    e.dataTransfer.effectAllowed = 'move';
                    e.dataTransfer.setData('text/plain', k);
                    const card = (e.currentTarget as HTMLElement).closest('.board-item');
                    if (card) e.dataTransfer.setDragImage(card, 40, 20);
                  }}
                  onDragEnd={() => { setDragging(null); setOver(null); }}
                >⠿</span>
              </div>
              {it.node}
            </div>
          );
        })}
      </div>
    </div>
  );
}
