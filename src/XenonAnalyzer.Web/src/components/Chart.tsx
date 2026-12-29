import { useEffect, useRef } from 'react';
import * as echarts from 'echarts/core';
import { BarChart, LineChart, PieChart, GraphChart, MapChart, LinesChart, EffectScatterChart, ScatterChart, HeatmapChart } from 'echarts/charts';
import { GridComponent, TooltipComponent, LegendComponent, DataZoomComponent, GeoComponent, VisualMapComponent } from 'echarts/components';
import { CanvasRenderer } from 'echarts/renderers';
import type { EChartsCoreOption } from 'echarts/core';

echarts.use([BarChart, LineChart, PieChart, GraphChart, MapChart, LinesChart, EffectScatterChart, ScatterChart, HeatmapChart,
  GridComponent, TooltipComponent, LegendComponent, DataZoomComponent, GeoComponent, VisualMapComponent, CanvasRenderer]);

export { echarts };

/** ECharts sarmalayıcı. Seçenekler değiştikçe grafiği günceller, boyut değişimine uyum sağlar. */
export function Chart({ option, height = 260, onClick }: { option: EChartsCoreOption; height?: number; onClick?: (name: string) => void }) {
  const ref = useRef<HTMLDivElement>(null);
  const chart = useRef<echarts.ECharts | null>(null);

  useEffect(() => {
    if (!ref.current) return;
    const dark = document.documentElement.dataset.theme !== 'light';
    chart.current = echarts.init(ref.current, dark ? 'dark' : undefined, { renderer: 'canvas' });
    const ro = new ResizeObserver(() => chart.current?.resize());
    ro.observe(ref.current);
    return () => {
      ro.disconnect();
      chart.current?.dispose();
      chart.current = null;
    };
  }, []);

  useEffect(() => {
    chart.current?.setOption({ backgroundColor: 'transparent', ...option }, true);
  }, [option]);

  useEffect(() => {
    if (!chart.current || !onClick) return;
    const h = (p: { name?: string; data?: unknown }) => {
      const d = p.data as { id?: string } | null | undefined;
      const k = (d && typeof d === 'object' && typeof d.id === 'string' ? d.id : undefined) ?? p.name;
      if (k) onClick(k);
    };
    chart.current.on('click', h);
    return () => {
      chart.current?.off('click', h);
    };
  }, [onClick]);

  return <div ref={ref} style={{ width: '100%', height }} />;
}
