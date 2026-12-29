import { feature } from 'topojson-client';
import type { Topology, GeometryCollection } from 'topojson-specification';
import type { FeatureCollection, Geometry, Position } from 'geojson';
import world from 'world-atlas/countries-110m.json';
import { echarts } from './components/Chart';

/** Dünya haritası (Natural Earth 1:110m, kamu malı) ve ülke merkezleri. */
let ready = false;
const centers = new Map<string, [number, number]>();

/** FortiGate'in ülke adları → haritadaki adlar */
const ALIAS: Record<string, string> = {
  'United States': 'United States of America', 'Russian Federation': 'Russia', 'Korea, Republic of': 'South Korea', 'Korea, Democratic People\'s Republic of': 'North Korea',
  'Iran, Islamic Republic of': 'Iran', 'Viet Nam': 'Vietnam', 'Czech Republic': 'Czechia', 'Moldova, Republic of': 'Moldova', 'Syrian Arab Republic': 'Syria',
  'Taiwan, Province of China': 'Taiwan', 'Bosnia and Herzegovina': 'Bosnia and Herz.', 'Dominican Republic': 'Dominican Rep.', 'Lao People\'s Democratic Republic': 'Laos',
  'Tanzania, United Republic of': 'Tanzania', 'Venezuela, Bolivarian Republic of': 'Venezuela', 'Bolivia, Plurinational State of': 'Bolivia', 'Macedonia, the Former Yugoslav Republic of': 'Macedonia',
  'North Macedonia': 'Macedonia', 'Congo, The Democratic Republic of the': 'Dem. Rep. Congo', 'Central African Republic': 'Central African Rep.', 'South Sudan': 'S. Sudan',
  'Côte d\'Ivoire': 'Côte d\'Ivoire', 'Ivory Coast': 'Côte d\'Ivoire', 'Türkiye': 'Turkey', 'Palestine, State of': 'Palestine', 'Libyan Arab Jamahiriya': 'Libya',
};
/** 1:110m haritada olmayan küçük ülkeler */
const EXTRA: Record<string, [number, number]> = {
  Singapore: [103.82, 1.35], 'Hong Kong': [114.17, 22.32], Bahrain: [50.56, 26.07], Malta: [14.38, 35.94], Luxembourg: [6.13, 49.82], Monaco: [7.42, 43.74],
  Seychelles: [55.45, -4.68], Mauritius: [57.55, -20.35], Maldives: [73.5, 4.17], Andorra: [1.52, 42.51], Liechtenstein: [9.55, 47.16], Macao: [113.54, 22.2],
  'Virgin Islands, British': [-64.62, 18.42], Gibraltar: [-5.35, 36.14], 'Saint Kitts and Nevis': [-62.78, 17.36], Barbados: [-59.54, 13.19], Bermuda: [-64.75, 32.3],
};

export function mapName(country: string) { return ALIAS[country] ?? country; }

function ringCentroid(ring: Position[]): { a: number; x: number; y: number } {
  let a = 0, x = 0, y = 0;
  for (let i = 0, j = ring.length - 1; i < ring.length; j = i++) {
    const f = ring[j][0] * ring[i][1] - ring[i][0] * ring[j][1];
    a += f; x += (ring[j][0] + ring[i][0]) * f; y += (ring[j][1] + ring[i][1]) * f;
  }
  a /= 2;
  return a === 0 ? { a: 0, x: ring[0][0], y: ring[0][1] } : { a: Math.abs(a), x: x / (6 * a), y: y / (6 * a) };
}

function center(g: Geometry): [number, number] | null {
  const polys: Position[][][] = g.type === 'Polygon' ? [g.coordinates] : g.type === 'MultiPolygon' ? g.coordinates : [];
  let best: { a: number; x: number; y: number } | null = null;
  for (const p of polys) { const c = ringCentroid(p[0]); if (!best || c.a > best.a) best = c; }
  return best ? [best.x, best.y] : null;
}

export function ensureWorld() {
  if (ready) return;
  const topo = world as unknown as Topology<{ countries: GeometryCollection<{ name: string }> }>;
  const geo = feature(topo, topo.objects.countries) as unknown as FeatureCollection<Geometry, { name: string }>;
  // Antarktika haritada yer kaplamasın
  geo.features = geo.features.filter((f) => f.properties.name !== 'Antarctica');
  // 180° boylamını kesen halkalar (Rusya'nın doğu ucu, Fiji) haritada yatay şerit çizer: batıdaki noktaları +360'a kaydır
  const fix = (ring: Position[]) => {
    let jump = false;
    for (let i = 1; i < ring.length; i++) if (Math.abs(ring[i][0] - ring[i - 1][0]) > 180) { jump = true; break; }
    if (jump) for (const pt of ring) if (pt[0] < 0) pt[0] += 360;
  };
  for (const f of geo.features) {
    const g = f.geometry;
    if (g.type === 'Polygon') g.coordinates.forEach(fix);
    else if (g.type === 'MultiPolygon') g.coordinates.forEach((poly) => poly.forEach(fix));
  }
  for (const f of geo.features) { const c = center(f.geometry); if (c) centers.set(f.properties.name, c); }
  // Fransa'nın denizaşırı toprakları merkezi kaydırır
  centers.set('France', [2.4, 46.6]); centers.set('Norway', [9, 61]); centers.set('United States of America', [-98, 39]); centers.set('Russia', [60, 57]);
  echarts.registerMap('world', geo as never);
  ready = true;
}

export function countryCenter(country: string): [number, number] | null {
  ensureWorld();
  return centers.get(mapName(country)) ?? EXTRA[country] ?? null;
}
