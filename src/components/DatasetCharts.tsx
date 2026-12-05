import type { GlobalShapFeature } from '../data/threatTraceSchema';

interface BinaryDonutChartProps {
  benignCount: number;
  attackCount: number;
}

interface MulticlassPieChartProps {
  distribution: Record<string, number>;
}

interface GlobalShapBarChartProps {
  features: GlobalShapFeature[];
  attackOnly: boolean;
  recordCount: number;
}

const PIE_PALETTE = [
  '#4F38FF', // Electric Indigo
  '#FF3B30', // High-Contrast Red
  '#00C2FF', // Cyan Blue
  '#FF9500', // Stark Amber
  '#C1FF00', // Neon Lime
  '#111111', // Stark Black
  '#9333EA', // Violet
];

function polarToCartesian(cx: number, cy: number, r: number, angleDeg: number) {
  const rad = ((angleDeg - 90) * Math.PI) / 180;
  return {
    x: cx + r * Math.cos(rad),
    y: cy + r * Math.sin(rad),
  };
}

function describeArcWedge(
  cx: number,
  cy: number,
  outerR: number,
  innerR: number,
  startAngle: number,
  endAngle: number
): string {
  const sweep = endAngle - startAngle;
  if (sweep >= 359.99) {
    // Full ring/circle path via two 180-degree arcs
    const p1 = polarToCartesian(cx, cy, outerR, 0);
    const p2 = polarToCartesian(cx, cy, outerR, 180);
    if (innerR <= 0) {
      return `M ${p1.x} ${p1.y} A ${outerR} ${outerR} 0 1 1 ${p2.x} ${p2.y} A ${outerR} ${outerR} 0 1 1 ${p1.x} ${p1.y} Z`;
    }
    const i1 = polarToCartesian(cx, cy, innerR, 0);
    const i2 = polarToCartesian(cx, cy, innerR, 180);
    return [
      `M ${p1.x} ${p1.y}`,
      `A ${outerR} ${outerR} 0 1 1 ${p2.x} ${p2.y}`,
      `A ${outerR} ${outerR} 0 1 1 ${p1.x} ${p1.y}`,
      `M ${i1.x} ${i1.y}`,
      `A ${innerR} ${innerR} 0 1 0 ${i2.x} ${i2.y}`,
      `A ${innerR} ${innerR} 0 1 0 ${i1.x} ${i1.y}`,
      'Z',
    ].join(' ');
  }

  const startOuter = polarToCartesian(cx, cy, outerR, startAngle);
  const endOuter = polarToCartesian(cx, cy, outerR, endAngle);
  const largeArc = sweep > 180 ? 1 : 0;

  if (innerR <= 0) {
    return [
      `M ${cx} ${cy}`,
      `L ${startOuter.x} ${startOuter.y}`,
      `A ${outerR} ${outerR} 0 ${largeArc} 1 ${endOuter.x} ${endOuter.y}`,
      'Z',
    ].join(' ');
  }

  const startInner = polarToCartesian(cx, cy, innerR, endAngle);
  const endInner = polarToCartesian(cx, cy, innerR, startAngle);
  return [
    `M ${startOuter.x} ${startOuter.y}`,
    `A ${outerR} ${outerR} 0 ${largeArc} 1 ${endOuter.x} ${endOuter.y}`,
    `L ${startInner.x} ${startInner.y}`,
    `A ${innerR} ${innerR} 0 ${largeArc} 0 ${endInner.x} ${endInner.y}`,
    'Z',
  ].join(' ');
}

export function BinaryDonutChart({ benignCount, attackCount }: BinaryDonutChartProps) {
  const total = benignCount + attackCount;
  const benignPct = total > 0 ? (benignCount / total) * 100 : 0;
  const attackPct = total > 0 ? (attackCount / total) * 100 : 0;
  const attackAngle = (attackPct / 100) * 360;

  return (
    <div className="bg-white border-2 border-black neo-shadow p-6 flex flex-col justify-between">
      <div className="pb-4 border-b border-dotted border-black flex items-center justify-between gap-2">
        <div>
          <div className="font-mono text-xs font-bold uppercase tracking-wider text-black">
            Binary Traffic Split (Donut)
          </div>
          <div className="text-xs text-black/70 mt-0.5">BENIGN vs ATTACK across uploaded CSV</div>
        </div>
        <span className="font-mono text-xs font-bold bg-[#F2F0E6] border border-black px-2 py-0.5 tabular-nums">
          N={total}
        </span>
      </div>

      <div className="my-6 flex flex-col sm:flex-row items-center justify-around gap-6">
        <svg viewBox="0 0 220 220" className="w-48 h-48 shrink-0" role="img" aria-label="Donut chart of BENIGN vs ATTACK traffic">
          {total === 0 ? (
            <circle cx="110" cy="110" r="88" fill="#F2F0E6" stroke="#000000" strokeWidth="2" />
          ) : (
            <>
              {attackCount > 0 && (
                <path
                  d={describeArcWedge(110, 110, 92, 54, 0, attackAngle)}
                  fill="#FF3B30"
                  stroke="#000000"
                  strokeWidth="2"
                />
              )}
              {benignCount > 0 && (
                <path
                  d={describeArcWedge(110, 110, 92, 54, attackAngle, 360)}
                  fill="#C1FF00"
                  stroke="#000000"
                  strokeWidth="2"
                />
              )}
            </>
          )}
          <circle cx="110" cy="110" r="52" fill="#FFFFFF" stroke="#000000" strokeWidth="2" />
          <text
            x="110"
            y="104"
            textAnchor="middle"
            className="font-extrabold fill-black"
            style={{ fontSize: '26px', fontFamily: 'Inter, sans-serif' }}
          >
            {total}
          </text>
          <text
            x="110"
            y="124"
            textAnchor="middle"
            className="font-bold fill-black/70"
            style={{ fontSize: '10px', fontFamily: 'Space Mono, monospace' }}
          >
            TOTAL FLOWS
          </text>
        </svg>

        <div className="w-full sm:w-48 space-y-3 font-mono text-xs">
          <div className="border-[1.5px] border-black p-3 bg-[#FF3B30] text-black">
            <div className="font-bold uppercase">ATTACK</div>
            <div className="mt-1 flex items-baseline justify-between tabular-nums">
              <span className="text-lg font-extrabold font-sans">{attackCount}</span>
              <span className="font-bold">{attackPct.toFixed(1)}%</span>
            </div>
          </div>
          <div className="border-[1.5px] border-black p-3 bg-[#C1FF00] text-black">
            <div className="font-bold uppercase">BENIGN</div>
            <div className="mt-1 flex items-baseline justify-between tabular-nums">
              <span className="text-lg font-extrabold font-sans">{benignCount}</span>
              <span className="font-bold">{benignPct.toFixed(1)}%</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export function MulticlassPieChart({ distribution }: MulticlassPieChartProps) {
  const entries = Object.entries(distribution).sort((a, b) => b[1] - a[1]);
  const totalAttacks = entries.reduce((sum, [, count]) => sum + count, 0);

  let currentAngle = 0;
  const slices = entries.map(([label, count], idx) => {
    const pct = totalAttacks > 0 ? (count / totalAttacks) * 100 : 0;
    const sweep = (pct / 100) * 360;
    const start = currentAngle;
    const end = currentAngle + sweep;
    currentAngle = end;
    return {
      label,
      count,
      pct,
      start,
      end,
      color: PIE_PALETTE[idx % PIE_PALETTE.length],
    };
  });

  return (
    <div className="bg-white border-2 border-black neo-shadow p-6 flex flex-col justify-between">
      <div className="pb-4 border-b border-dotted border-black flex items-center justify-between gap-2">
        <div>
          <div className="font-mono text-xs font-bold uppercase tracking-wider text-black">
            Multiclass Attack Breakdown (Pie)
          </div>
          <div className="text-xs text-black/70 mt-0.5">Stage 2 threat families detected in dataset</div>
        </div>
        <span className="font-mono text-xs font-bold bg-[#F2F0E6] border border-black px-2 py-0.5 tabular-nums">
          {entries.length} TYPES
        </span>
      </div>

      {totalAttacks === 0 ? (
        <div className="my-8 p-6 border border-dotted border-black bg-[#C1FF00] font-mono text-xs font-bold text-black text-center">
          NO ATTACK CATEGORIES DETECTED — 100% BENIGN DATASET
        </div>
      ) : (
        <div className="my-6 flex flex-col sm:flex-row items-center justify-around gap-6">
          <svg viewBox="0 0 220 220" className="w-48 h-48 shrink-0" role="img" aria-label="Pie chart of Multiclass attack categories">
            {slices.map((slice) => (
              <path
                key={slice.label}
                d={describeArcWedge(110, 110, 92, 0, slice.start, slice.end)}
                fill={slice.color}
                stroke="#000000"
                strokeWidth="2"
              />
            ))}
          </svg>

          <div className="w-full sm:flex-1 max-w-xs divide-y divide-black border-[1.5px] border-black bg-white">
            {slices.map((slice) => (
              <div key={slice.label} className="px-3 py-2 flex items-center justify-between gap-2 text-xs">
                <div className="flex items-center gap-2 min-w-0">
                  <span
                    className="w-3.5 h-3.5 border border-black shrink-0"
                    style={{ backgroundColor: slice.color }}
                    aria-hidden="true"
                  />
                  <span className="font-bold text-black truncate">{slice.label}</span>
                </div>
                <span className="font-mono font-bold tabular-nums text-black shrink-0">
                  {slice.count} ({slice.pct.toFixed(0)}%)
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

export function GlobalShapBarChart({ features, attackOnly, recordCount }: GlobalShapBarChartProps) {
  const maxVal = Math.max(0.1, ...features.map((f) => f.mean_abs_shap));
  const barColor = attackOnly ? '#EF4444' : '#4F38FF';

  return (
    <div className="bg-white border-2 border-black neo-shadow p-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 pb-5 border-b border-dotted border-black">
        <div>
          <div className="font-mono text-xs font-bold uppercase tracking-wider text-black">
            Global Feature Importance — Mean(|SHAP|)
          </div>
          <p className="font-mono text-xs text-black/75 mt-1 tabular-nums">
            AGGREGATED ACROSS {recordCount.toLocaleString()} {attackOnly ? 'ATTACK-ONLY' : 'TOTAL'} FLOWS
          </p>
        </div>
        <span
          className={`font-mono text-xs font-bold uppercase px-3 py-1 border-[1.5px] border-black self-start sm:self-auto ${
            attackOnly ? 'bg-[#FF3B30] text-black' : 'bg-[#4F38FF] text-white'
          }`}
        >
          {attackOnly ? 'Filter: Attack Only' : 'Scope: Entire Dataset'}
        </span>
      </div>

      {features.length === 0 ? (
        <div className="mt-5 p-6 border border-dotted border-black bg-[#F2F0E6] font-mono text-xs font-bold text-black">
          No records match the current filter to compute Global SHAP values.
        </div>
      ) : (
        <div className="mt-5 space-y-2.5">
          {features.map((item) => {
            const pct = Math.min(100, (item.mean_abs_shap / maxVal) * 100);
            return (
              <div key={item.feature} className="grid grid-cols-12 items-center gap-3 py-1">
                <div className="col-span-12 sm:col-span-4 text-xs font-bold text-black sm:text-right truncate">
                  {item.feature}
                </div>
                <div className="col-span-9 sm:col-span-6 h-5 bg-[#F2F0E6] border border-black relative">
                  <div
                    className="h-full border-r border-black transition-all duration-150"
                    style={{ width: `${Math.max(3, pct)}%`, backgroundColor: barColor }}
                  />
                </div>
                <div className="col-span-3 sm:col-span-2 text-right font-mono text-xs font-bold tabular-nums text-black">
                  {item.mean_abs_shap.toFixed(4)}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
