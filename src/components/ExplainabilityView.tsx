import { useMemo, useState } from 'react';
import { ArrowLeft, ShieldAlert } from 'lucide-react';
import type {
  BatchAnalysisResult,
  FlowRecord,
  PredictionResult,
} from '../data/threatTraceSchema';
import { GlobalShapBarChart } from './DatasetCharts';
import { ShapBarChart } from './ShapBarChart';

interface ExplainabilityViewProps {
  prediction: PredictionResult | null;
  batchAnalysis: BatchAnalysisResult | null;
  selectedRow: number | null;
  flows: FlowRecord[];
  onSelectFlowRow: (rowIdx: number) => void;
  onBackToAnalyze: () => void;
}

export function ExplainabilityView({
  prediction,
  batchAnalysis,
  selectedRow,
  flows,
  onSelectFlowRow,
  onBackToAnalyze,
}: ExplainabilityViewProps) {
  // Default view: Global Analysis (Entire Dataset)
  const [analysisScope, setAnalysisScope] = useState<'global' | 'local'>('global');
  // Unchecked by default -> shows complete dataset & overall dataset SHAP
  const [attackDataOnly, setAttackDataOnly] = useState<boolean>(false);
  // In dropdown, 'all' = default Whole Dataset SHAP, or specific CSV row index
  const [dropdownSelection, setDropdownSelection] = useState<'all' | number>('all');
  const [topK, setTopK] = useState<number>(10);

  const batchRowMap = useMemo(
    () => new Map((batchAnalysis?.row_results ?? []).map((r) => [r.row_index, r])),
    [batchAnalysis]
  );

  // Filter records strictly when "Show Attack Data Only" is checked
  const filteredFlows = useMemo(() => {
    if (!attackDataOnly) return flows;
    return flows.filter((f) => batchRowMap.get(f.id)?.binary_prediction === 'ATTACK');
  }, [flows, attackDataOnly, batchRowMap]);

  // Guard against stale row IDs when CSV changes or Attack-Only filter excludes the active row
  const effectiveDropdownSelection = useMemo<'all' | number>(() => {
    if (dropdownSelection === 'all') return 'all';
    return filteredFlows.some((f) => f.id === dropdownSelection) ? dropdownSelection : 'all';
  }, [dropdownSelection, filteredFlows]);

  const activeGlobalShap = useMemo(() => {
    if (!batchAnalysis) return [];
    return attackDataOnly
      ? batchAnalysis.global_shap_attack_only
      : batchAnalysis.global_shap_all;
  }, [batchAnalysis, attackDataOnly]);

  const handleToggleAttackOnly = (checked: boolean) => {
    setAttackDataOnly(checked);

    if (checked && batchAnalysis) {
      const firstAttack = batchAnalysis.row_results.find((r) => r.binary_prediction === 'ATTACK');
      if (effectiveDropdownSelection !== 'all') {
        const currentIsAttack =
          batchRowMap.get(effectiveDropdownSelection)?.binary_prediction === 'ATTACK';
        if (!currentIsAttack) {
          if (firstAttack) {
            setDropdownSelection(firstAttack.row_index);
            onSelectFlowRow(firstAttack.row_index);
          } else {
            setDropdownSelection('all');
          }
        }
      }
    }
  };

  const handleDropdownChange = (rawVal: string) => {
    if (rawVal === 'all') {
      setDropdownSelection('all');
      setAnalysisScope('global');
      return;
    }
    const rowIdx = Number(rawVal);
    setDropdownSelection(rowIdx);
    setAnalysisScope('local');
    onSelectFlowRow(rowIdx);
  };

  const handleSwitchScope = (nextScope: 'global' | 'local') => {
    setAnalysisScope(nextScope);
    if (nextScope === 'global') {
      setDropdownSelection('all');
      return;
    }
    if (effectiveDropdownSelection !== 'all') {
      onSelectFlowRow(effectiveDropdownSelection);
    }
  };

  // Compute Attack-Only summary metadata (rendered ONLY when checkbox is checked)
  const attackOnlyStats = useMemo(() => {
    if (!attackDataOnly || !batchAnalysis) return null;
    const categories = Object.entries(batchAnalysis.multiclass_distribution).sort(
      (a, b) => b[1] - a[1]
    );
    return {
      count: batchAnalysis.attack_count,
      total: batchAnalysis.total_rows,
      topCategory: categories[0]?.[0] ?? 'None',
      topDriver: batchAnalysis.global_shap_attack_only[0]?.feature ?? '—',
    };
  }, [attackDataOnly, batchAnalysis]);

  // Strict empty state when no dataset has been uploaded and analyzed yet
  if (!batchAnalysis) {
    return (
      <div className="space-y-6">
        <div>
          <div className="inline-block bg-black text-[#C1FF00] font-mono text-xs font-bold uppercase tracking-wider px-3 py-1">
            03 Explainability
          </div>

          <div className="bg-white border-2 border-black neo-shadow p-6 sm:p-8">
            <div className="border-l-[3px] border-[#EF4444] pl-5">
              <h1 className="text-2xl sm:text-4xl font-extrabold tracking-tight text-black">
                Explainable AI — SHAP analysis
              </h1>
              <p className="mt-2 text-sm sm:text-base text-black/80 max-w-2xl">
                Upload a CSV dataset and click ANALYZE on 01 Analyze Traffic to compute global and row-level SHAP feature importances.
              </p>
            </div>

            <div className="mt-6">
              <button
                type="button"
                onClick={onBackToAnalyze}
                className="neo-btn inline-flex items-center gap-2 bg-[#C1FF00] text-black font-mono text-xs font-bold uppercase tracking-wider px-5 py-3 cursor-pointer"
              >
                <ArrowLeft className="w-4 h-4" />
                Go to 01 Analyze Traffic
              </button>
            </div>
          </div>
        </div>
      </div>
    );
  }

  const fullScopedRowCount = attackDataOnly ? batchAnalysis.attack_count : batchAnalysis.total_rows;
  const isShowingRowLevelChart = analysisScope === 'local' && effectiveDropdownSelection !== 'all';

  return (
    <div className="space-y-6">
      {/* Header with Thin Red Vertical Accent Line */}
      <div>
        <div className="inline-block bg-black text-[#C1FF00] font-mono text-xs font-bold uppercase tracking-wider px-3 py-1">
          03 Explainability
        </div>

        <div className="bg-white border-2 border-black neo-shadow p-6 sm:p-8 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-6">
          <div className="border-l-[3px] border-[#EF4444] pl-5">
            <h1 className="text-2xl sm:text-4xl font-extrabold tracking-tight text-black">
              Explainable AI — SHAP analysis
            </h1>
            <p className="mt-2 text-sm sm:text-base text-black/80 max-w-2xl">
              Understand why ThreatTrace classified a network flow as normal or malicious.
            </p>
          </div>

          <button
            type="button"
            onClick={onBackToAnalyze}
            className="neo-btn inline-flex items-center gap-1.5 bg-white text-black font-mono text-xs font-bold uppercase px-4 py-2.5 cursor-pointer whitespace-nowrap self-start lg:self-auto shrink-0"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            01 Analyze Traffic
          </button>
        </div>
      </div>

      {/* Clean, Aligned Controls Bar */}
      <section className="bg-white border-2 border-black neo-shadow p-5 space-y-4">
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4">
          <div
            className="grid grid-cols-1 sm:grid-cols-2 border-2 border-black bg-white shrink-0"
            role="radiogroup"
            aria-label="SHAP analysis view scope"
          >
            <button
              type="button"
              role="radio"
              aria-checked={analysisScope === 'global'}
              onClick={() => handleSwitchScope('global')}
              className={`px-4 py-2.5 font-mono text-xs font-bold uppercase tracking-wider cursor-pointer whitespace-nowrap border-b-2 sm:border-b-0 sm:border-r-2 border-black transition-colors ${
                analysisScope === 'global'
                  ? 'bg-[#4F38FF] text-white'
                  : 'bg-white text-black hover:bg-[#F2F0E6]'
              }`}
            >
              Global Analysis (Entire Dataset)
            </button>
            <button
              type="button"
              role="radio"
              aria-checked={analysisScope === 'local'}
              onClick={() => handleSwitchScope('local')}
              className={`px-4 py-2.5 font-mono text-xs font-bold uppercase tracking-wider cursor-pointer whitespace-nowrap transition-colors ${
                analysisScope === 'local'
                  ? 'bg-[#4F38FF] text-white'
                  : 'bg-white text-black hover:bg-[#F2F0E6]'
              }`}
            >
              Local Analysis (Single Row)
            </button>
          </div>

          <div className="flex flex-col sm:flex-row sm:items-center gap-3">
            <label
              className={`inline-flex items-center gap-2.5 border-2 border-black px-3.5 py-2 cursor-pointer select-none transition-colors shrink-0 ${
                attackDataOnly ? 'bg-[#FF3B30] text-black' : 'bg-[#F2F0E6] text-black hover:bg-[#E7E4D8]'
              }`}
            >
              <input
                type="checkbox"
                checked={attackDataOnly}
                onChange={(e) => handleToggleAttackOnly(e.target.checked)}
                className="w-4 h-4 accent-black cursor-pointer"
              />
              <span className="font-mono text-xs font-bold uppercase whitespace-nowrap">
                Show Attack Data Only
              </span>
            </label>

            <select
              aria-label="Select flow row for SHAP chart"
              value={effectiveDropdownSelection === 'all' ? 'all' : String(effectiveDropdownSelection)}
              onChange={(e) => handleDropdownChange(e.target.value)}
              className="border-2 border-black bg-white px-3 py-2 font-mono text-xs font-bold text-black focus:outline-none cursor-pointer min-w-[260px]"
            >
              <option value="all">
                {attackDataOnly
                  ? `WHOLE DATASET — ATTACK ROWS ONLY (${fullScopedRowCount.toLocaleString()})`
                  : `WHOLE DATASET — OVERALL SHAP (${fullScopedRowCount.toLocaleString()} FLOWS)`}
              </option>
              {filteredFlows.slice(0, 40).map((f) => {
                const rowSum = batchRowMap.get(f.id);
                const suffix = rowSum?.threat_category
                  ? ` [${rowSum.threat_category}]`
                  : rowSum
                    ? ` [${rowSum.binary_prediction}]`
                    : '';
                return (
                  <option key={f.id} value={String(f.id)}>
                    ROW #{f.id.toLocaleString()} · Port {f.features['Destination Port']}
                    {suffix}
                  </option>
                );
              })}
            </select>
          </div>
        </div>
      </section>

      {/* Attack-Only Filter Panel — Appears ONLY when "Show Attack Data Only" is checked */}
      {attackOnlyStats && (
        <section className="bg-[#FF3B30] border-2 border-black neo-shadow p-5 text-black flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <ShieldAlert className="w-5 h-5 shrink-0 mt-0.5 text-black" />
            <div>
              <div className="font-mono text-xs font-bold uppercase tracking-wider">
                Attack-Only Filter Active
              </div>
              <p className="mt-1 text-sm font-bold">
                Isolating {attackOnlyStats.count.toLocaleString()} ATTACK flows out of{' '}
                {attackOnlyStats.total.toLocaleString()} total records · Dominant threat:{' '}
                {attackOnlyStats.topCategory} · Primary attack SHAP driver: {attackOnlyStats.topDriver}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => handleToggleAttackOnly(false)}
            className="neo-btn bg-white text-black font-mono text-xs font-bold uppercase px-3 py-1.5 cursor-pointer whitespace-nowrap self-start sm:self-auto"
          >
            Show Complete Dataset
          </button>
        </section>
      )}

      {/* Main SHAP Visualization */}
      {!isShowingRowLevelChart ? (
        <GlobalShapBarChart
          features={activeGlobalShap}
          attackOnly={attackDataOnly}
          recordCount={fullScopedRowCount}
        />
      ) : !prediction || selectedRow === null ? (
        <div className="bg-white border-2 border-dotted border-black p-8 font-mono text-xs font-bold text-black">
          Select a row from the dropdown or table below to inspect Local SHAP feature impacts.
        </div>
      ) : (
        <>
          <div className="grid grid-cols-1 sm:grid-cols-3 border-2 border-black bg-white">
            <div
              className={`p-4 border-b sm:border-b-0 sm:border-r border-black ${
                prediction.binary_prediction === 'ATTACK'
                  ? 'bg-[#FF3B30] text-black'
                  : 'bg-[#22C55E] text-black'
              }`}
            >
              <div className="font-mono text-[11px] font-bold uppercase">
                Row #{selectedRow.toLocaleString()} Verdict
              </div>
              <div className="mt-1 text-xl font-extrabold">{prediction.binary_prediction}</div>
            </div>
            <div className="p-4 border-b sm:border-b-0 sm:border-r border-black">
              <div className="font-mono text-[11px] font-bold uppercase text-black/60">
                Multiclass Category
              </div>
              <div className="mt-1 text-xl font-extrabold text-black">
                {prediction.threat_category ?? 'Skipped (Benign)'}
              </div>
            </div>
            <div className="p-4">
              <div className="font-mono text-[11px] font-bold uppercase text-black/60">
                Attack Probability
              </div>
              <div className="mt-1 text-xl font-extrabold font-mono tabular-nums text-black">
                {(prediction.attack_probability * 100).toFixed(2)}%
              </div>
            </div>
          </div>

          <ShapBarChart
            contributions={prediction.shap_contributions}
            baseValue={prediction.shap_base_value}
            topK={topK}
            onTopKChange={setTopK}
          />
        </>
      )}

      {/* Filtered Records Table Below Charts */}
      <section>
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="inline-block bg-black text-white font-mono text-xs font-bold uppercase tracking-wider px-3 py-1">
            Explained Records ({fullScopedRowCount.toLocaleString()}{' '}
            {attackDataOnly ? 'Attack Rows Only' : 'Complete Dataset'})
          </div>
          <span className="font-mono text-xs font-bold text-black/75">
            CLICK ANY RECORD TO INSPECT ITS LOCAL SHAP
          </span>
        </div>

        <div className="bg-white border-2 border-black neo-shadow overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b-2 border-black bg-[#F2F0E6] font-mono text-xs font-bold uppercase">
                <th className="py-2.5 px-3 border-r border-dotted border-black">Row</th>
                <th className="py-2.5 px-3 border-r border-dotted border-black">Verdict</th>
                <th className="py-2.5 px-3 border-r border-dotted border-black">Category</th>
                <th className="py-2.5 px-3 text-right border-r border-dotted border-black">Attack Prob</th>
                <th className="py-2.5 px-3 text-right border-r border-dotted border-black">Dest Port</th>
                <th className="py-2.5 px-3 text-right border-r border-dotted border-black">Duration (us)</th>
                <th className="py-2.5 px-3 text-right">Flow Bytes/s</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-black font-mono text-xs">
              {filteredFlows.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-6 px-4 text-center text-black/70">
                    No attack records found in the current dataset.
                  </td>
                </tr>
              ) : (
                filteredFlows.slice(0, 30).map((row) => {
                  const summary = batchRowMap.get(row.id);
                  const isActiveRow = isShowingRowLevelChart && row.id === selectedRow;
                  return (
                    <tr
                      key={row.id}
                      onClick={() => {
                        setAnalysisScope('local');
                        setDropdownSelection(row.id);
                        onSelectFlowRow(row.id);
                      }}
                      className={`cursor-pointer transition-colors ${
                        isActiveRow ? 'bg-[#C1FF00] font-bold' : 'hover:bg-[#F2F0E6]'
                      }`}
                    >
                      <td className="py-2.5 px-3 tabular-nums border-r border-dotted border-black">
                        #{row.id.toLocaleString()}
                      </td>
                      <td className="py-2.5 px-3 border-r border-dotted border-black font-bold">
                        {summary?.binary_prediction === 'ATTACK' ? (
                          <span className="text-[#DC2626]">ATTACK</span>
                        ) : (
                          <span className="text-[#16A34A]">{summary?.binary_prediction ?? 'PENDING'}</span>
                        )}
                      </td>
                      <td className="py-2.5 px-3 font-sans font-bold border-r border-dotted border-black whitespace-nowrap">
                        {summary?.threat_category ?? '—'}
                      </td>
                      <td className="py-2.5 px-3 text-right tabular-nums border-r border-dotted border-black">
                        {summary ? `${(summary.attack_probability * 100).toFixed(2)}%` : '—'}
                      </td>
                      <td className="py-2.5 px-3 text-right tabular-nums border-r border-dotted border-black">
                        {row.features['Destination Port']}
                      </td>
                      <td className="py-2.5 px-3 text-right tabular-nums border-r border-dotted border-black">
                        {row.features['Flow Duration'].toLocaleString()}
                      </td>
                      <td className="py-2.5 px-3 text-right tabular-nums">
                        {row.features['Flow Bytes/s'].toLocaleString(undefined, { maximumFractionDigits: 1 })}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
