import { useState } from 'react';
import type { ShapContribution } from '../data/threatTraceSchema';

interface ShapBarChartProps {
  contributions: ShapContribution[];
  baseValue: number;
  topK: number;
  onTopKChange: (k: number) => void;
}

function formatObservedValue(val: number): string {
  if (Math.abs(val) >= 1_000_000) return `${(val / 1_000_000).toFixed(2)}M`;
  if (Math.abs(val) >= 10_000) return `${(val / 1_000).toFixed(1)}k`;
  if (Number.isInteger(val)) return String(val);
  return val.toFixed(2);
}

export function ShapBarChart({ contributions, baseValue, topK, onTopKChange }: ShapBarChartProps) {
  const [hoveredFeature, setHoveredFeature] = useState<string | null>(null);
  const visible = contributions.slice(0, topK);
  const maxAbs = Math.max(0.15, ...visible.map((c) => Math.abs(c.shap_value)));

  return (
    <div className="bg-white border-2 border-black neo-shadow p-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 pb-5 border-b border-dotted border-black">
        <div>
          <div className="font-mono text-xs font-bold uppercase tracking-wider text-black">
            TreeSHAP Horizontal Impact Distribution
          </div>
          <p className="font-mono text-xs text-black/75 mt-1 tabular-nums">
            BASE LOG-ODDS: {baseValue.toFixed(4)} · RED = ATTACK · BLUE = BENIGN
          </p>
        </div>

        <div className="flex items-center border-[1.5px] border-black bg-[#F2F0E6] self-start shrink-0" role="group" aria-label="Top SHAP feature count">
          {[8, 10, 15].map((k) => (
            <button
              key={k}
              type="button"
              onClick={() => onTopKChange(k)}
              className={`px-3 py-1.5 font-mono text-xs font-bold uppercase transition-colors whitespace-nowrap shrink-0 cursor-pointer border-r last:border-r-0 border-black ${
                topK === k
                  ? 'bg-[#C1FF00] text-black'
                  : 'bg-white text-black hover:bg-[#F2F0E6]'
              }`}
            >
              Top {k}
            </button>
          ))}
        </div>
      </div>

      <div className="mt-5 space-y-2">
        {visible.map((item) => {
          const isPositive = item.shap_value >= 0;
          const pct = Math.min(100, (Math.abs(item.shap_value) / maxAbs) * 100);
          const isHovered = hoveredFeature === item.feature;

          return (
            <div
              key={item.feature}
              onMouseEnter={() => setHoveredFeature(item.feature)}
              onMouseLeave={() => setHoveredFeature(null)}
              className={`grid grid-cols-12 items-center gap-3 px-2 py-1.5 border border-transparent transition-colors ${
                isHovered ? 'bg-[#F2F0E6] border-dotted border-black' : ''
              }`}
            >
              <div className="col-span-12 sm:col-span-4 flex items-baseline justify-between sm:justify-end gap-2 min-w-0">
                <span className="text-xs font-bold text-black truncate" title={item.feature}>
                  {item.feature}
                </span>
                <span className="text-[11px] font-mono tabular-nums text-black/60 shrink-0">
                  [{formatObservedValue(item.value)}]
                </span>
              </div>

              <div className="col-span-9 sm:col-span-6 grid grid-cols-2 items-center h-6 relative">
                {/* Stark vertical zero baseline */}
                <div className="absolute left-1/2 top-0 bottom-0 w-[1.5px] bg-black z-10" aria-hidden="true" />

                {/* Left half (negative / benign-pushing blue bar, 0px corners) */}
                <div className="flex justify-end h-full items-center">
                  {!isPositive && (
                    <div
                      className="h-4 bg-[#2563EB] border border-black border-r-0 transition-all duration-150"
                      style={{ width: `${Math.max(4, pct)}%` }}
                    />
                  )}
                </div>

                {/* Right half (positive / attack-pushing red bar, 0px corners) */}
                <div className="flex justify-start h-full items-center">
                  {isPositive && (
                    <div
                      className="h-4 bg-[#EF4444] border border-black border-l-0 transition-all duration-150"
                      style={{ width: `${Math.max(4, pct)}%` }}
                    />
                  )}
                </div>
              </div>

              <div className="col-span-3 sm:col-span-2 text-right font-mono text-xs font-bold tabular-nums">
                <span className={isPositive ? 'text-[#DC2626]' : 'text-[#2563EB]'}>
                  {isPositive ? '+' : ''}
                  {item.shap_value.toFixed(4)}
                </span>
              </div>
            </div>
          );
        })}
      </div>

      {/* Axis labels */}
      <div className="grid grid-cols-12 gap-3 mt-4 pt-3 border-t border-black text-[11px] font-mono font-bold tabular-nums text-black/75">
        <div className="hidden sm:block sm:col-span-4 text-right uppercase">Feature [Value]</div>
        <div className="col-span-9 sm:col-span-6 flex items-center justify-between px-1">
          <span>-{maxAbs.toFixed(2)} BENIGN</span>
          <span>0.00</span>
          <span>+{maxAbs.toFixed(2)} ATTACK</span>
        </div>
        <div className="col-span-3 sm:col-span-2 text-right uppercase">SHAP</div>
      </div>
    </div>
  );
}
