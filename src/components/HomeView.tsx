import { useMemo, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowLeft, ArrowRight, BarChart3, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { BatchAnalysisResult, FlowRecord } from '../data/threatTraceSchema';

interface HomeViewProps {
  flows: FlowRecord[];
  batchAnalysis: BatchAnalysisResult | null;
  onAnalyzeDataset: () => void;
  onInspectRow: (rowIndex: number) => void;
  onNavigate: (tab: 'analyze' | 'overview' | 'explainability') => void;
}

type OverviewFilter = 'all' | 'attack' | 'benign';

const PIE_COLORS = ['#FF3B30', '#4F38FF', '#00C2FF', '#FF9500', '#C1FF00', '#111111', '#9333EA'];

export function HomeView({
  flows,
  batchAnalysis,
  onAnalyzeDataset,
  onInspectRow,
  onNavigate,
}: HomeViewProps) {
  const [datasetFilter, setDatasetFilter] = useState<OverviewFilter>('all');

  const flowById = useMemo(() => new Map(flows.map((f) => [f.id, f])), [flows]);

  const totalFlows = batchAnalysis?.total_rows ?? 0;
  const attackFlows = batchAnalysis?.attack_count ?? 0;
  const normalFlows = batchAnalysis?.benign_count ?? 0;
  const threatRate = totalFlows > 0 ? (attackFlows / totalFlows) * 100 : 0;

  // Exact full-dataset scoped totals (accurate across 400,000+ rows)
  const scopedAttackCount = datasetFilter === 'benign' ? 0 : attackFlows;
  const scopedBenignCount = datasetFilter === 'attack' ? 0 : normalFlows;
  const scopedTotal = scopedAttackCount + scopedBenignCount;
  const scopedThreatPct = scopedTotal > 0 ? (scopedAttackCount / scopedTotal) * 100 : 0;

  // Scoped sampled rows for Top Risk Traffic Records table
  const scopedSampleRows = useMemo(() => {
    const allSample = batchAnalysis?.row_results ?? [];
    if (datasetFilter === 'attack') {
      return allSample.filter((r) => r.binary_prediction === 'ATTACK');
    }
    if (datasetFilter === 'benign') {
      return allSample.filter((r) => r.binary_prediction === 'BENIGN');
    }
    return allSample;
  }, [batchAnalysis, datasetFilter]);

  // Automated Insights computed from exact full-dataset aggregates
  const insights = useMemo(() => {
    if (!batchAnalysis) return null;

    const sortedAttacks = Object.entries(batchAnalysis.multiclass_distribution).sort(
      (a, b) => b[1] - a[1]
    );
    const dominant = sortedAttacks[0];
    const dominantThreat =
      datasetFilter === 'benign'
        ? 'Benign Traffic Scope'
        : dominant
          ? dominant[0]
          : 'None (100% Normal Traffic)';
    const dominantCount =
      datasetFilter === 'benign' ? normalFlows : dominant ? dominant[1] : 0;
    const dominantShare =
      datasetFilter === 'benign'
        ? totalFlows > 0
          ? Math.round((normalFlows / totalFlows) * 100)
          : 0
        : attackFlows > 0
          ? Math.round((dominantCount / attackFlows) * 100)
          : 0;
    const topDriver =
      datasetFilter === 'attack'
        ? batchAnalysis.global_shap_attack_only[0]?.feature ?? 'Flow Packets/s'
        : batchAnalysis.global_shap_all[0]?.feature ?? 'Flow Packets/s';

    const scopeText =
      datasetFilter === 'all'
        ? 'Whole Dataset'
        : datasetFilter === 'attack'
          ? 'Attack Only'
          : 'Benign Only';

    const summaryLines =
      datasetFilter === 'benign'
        ? [
            `Viewing ${normalFlows.toLocaleString()} cleared Normal (BENIGN) flows (${(100 - threatRate).toFixed(1)}% of ${totalFlows.toLocaleString()} total flows).`,
            `All benign flows were short-circuited after Stage 1 binary gating without invoking the 15-class classifier.`,
          ]
        : attackFlows > 0
          ? [
              `Active filter [${scopeText}]: showing ${scopedTotal.toLocaleString()} flows (${scopedAttackCount.toLocaleString()} ATTACK, ${scopedBenignCount.toLocaleString()} BENIGN).`,
              `${dominant ? dominant[0] : 'Attack'} is the dominant threat signature with ${(dominant?.[1] ?? 0).toLocaleString()} flagged flow${(dominant?.[1] ?? 0) === 1 ? '' : 's'} (${attackFlows > 0 ? Math.round(((dominant?.[1] ?? 0) / attackFlows) * 100) : 0}% of detected attacks).`,
              `Primary XGBoost SHAP feature driver across this scope is ${topDriver} (full batch analyzed in ${batchAnalysis.latency_ms.toLocaleString()} ms).`,
            ]
          : [
              `All ${totalFlows.toLocaleString()} analyzed network flows cleared Stage 1 binary gating as Normal (BENIGN) traffic.`,
              `Stage 2 multiclass inference was skipped across the batch (${batchAnalysis.latency_ms.toLocaleString()} ms).`,
            ];

    return {
      dominantThreat,
      dominantCount,
      dominantShare,
      topDriver,
      summaryLines,
    };
  }, [
    batchAnalysis,
    datasetFilter,
    normalFlows,
    totalFlows,
    attackFlows,
    scopedTotal,
    scopedAttackCount,
    scopedBenignCount,
    threatRate,
  ]);

  // 1. Donut Chart data (exact full-dataset counts)
  const donutData = useMemo(
    () =>
      [
        { name: 'Normal (BENIGN)', value: scopedBenignCount, color: '#22C55E' },
        { name: 'ATTACK', value: scopedAttackCount, color: '#FF3B30' },
      ].filter((d) => d.value > 0),
    [scopedBenignCount, scopedAttackCount]
  );

  // 2. Horizontal Bar Chart data (exact full-dataset multiclass counts)
  const categoryBarData = useMemo(() => {
    if (!batchAnalysis) return [];
    if (datasetFilter === 'benign') {
      return normalFlows > 0 ? [{ name: 'BENIGN', count: normalFlows }] : [];
    }
    const entries = Object.entries(batchAnalysis.multiclass_distribution)
      .map(([name, count]) => ({ name, count }))
      .sort((a, b) => b.count - a.count);
    if (entries.length === 0 && datasetFilter === 'all' && normalFlows > 0) {
      return [{ name: 'BENIGN', count: normalFlows }];
    }
    return entries;
  }, [batchAnalysis, datasetFilter, normalFlows]);

  // 3. Category Distribution Pie Chart data (exact full-dataset counts)
  const categoryPieData = useMemo(() => {
    if (!batchAnalysis) return [];
    const items: Array<{ name: string; value: number; color: string }> = [];

    if (datasetFilter !== 'attack' && normalFlows > 0) {
      items.push({ name: 'BENIGN (Normal)', value: normalFlows, color: '#22C55E' });
    }
    if (datasetFilter !== 'benign') {
      const sortedAttacks = Object.entries(batchAnalysis.multiclass_distribution).sort(
        (a, b) => b[1] - a[1]
      );
      sortedAttacks.forEach(([name, value], idx) => {
        if (value > 0) {
          items.push({
            name,
            value,
            color: PIE_COLORS[idx % PIE_COLORS.length],
          });
        }
      });
    }

    return items.sort((a, b) => b.value - a.value);
  }, [batchAnalysis, datasetFilter, normalFlows]);

  // Top Risk Traffic Records sorted descending by attack probability
  const topRiskRecords = useMemo(() => {
    return [...scopedSampleRows]
      .sort((a, b) => b.attack_probability - a.attack_probability)
      .slice(0, 12)
      .map((row) => ({
        ...row,
        flow: flowById.get(row.row_index),
      }));
  }, [scopedSampleRows, flowById]);

  // Strict empty state when no dataset has been uploaded and analyzed yet
  if (!batchAnalysis || !insights) {
    return (
      <div className="space-y-6">
        <div>
          <div className="inline-block bg-black text-[#C1FF00] font-mono text-xs font-bold uppercase tracking-wider px-3 py-1">
            02 Overview · Data Visualization
          </div>
          <section className="bg-white border-2 border-black neo-shadow p-6 sm:p-8">
            <h1 className="text-3xl sm:text-5xl font-extrabold tracking-tight text-black leading-[1.04]">
              Network security overview
            </h1>
            <p className="mt-3 text-sm sm:text-base text-black/80 max-w-2xl">
              Upload a CSV dataset and click ANALYZE on 01 Analyze Traffic to populate full-dataset overview metrics, attack distributions, and top-risk traffic records.
            </p>
            <div className="mt-6">
              <button
                type="button"
                onClick={() => onNavigate('analyze')}
                className="neo-btn inline-flex items-center gap-2 bg-[#C1FF00] text-black font-mono text-xs font-bold uppercase tracking-wider px-5 py-3 cursor-pointer"
              >
                <ArrowLeft className="w-4 h-4" />
                Go to 01 Analyze Traffic
              </button>
            </div>
          </section>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header + Dataset Scope Filter Buttons */}
      <div>
        <div className="inline-block bg-black text-[#C1FF00] font-mono text-xs font-bold uppercase tracking-wider px-3 py-1">
          02 Overview · Data Visualization
        </div>

        <section className="bg-white border-2 border-black neo-shadow p-6 sm:p-8 flex flex-col gap-6">
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
            <div className="max-w-3xl">
              <h1 className="text-3xl sm:text-5xl font-extrabold tracking-tight text-black leading-[1.04]">
                Network security overview
              </h1>
              <p className="mt-3 text-sm sm:text-base text-black/80 leading-relaxed">
                Visual command center summarizing batch traffic volume, Normal vs ATTACK ratios, multiclass attack breakdowns, category pie share, and top-risk traffic records ranked by confidence.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-3 shrink-0">
              <button
                type="button"
                onClick={onAnalyzeDataset}
                className="neo-btn inline-flex items-center gap-2 bg-[#C1FF00] text-black font-mono text-xs font-bold uppercase tracking-wider px-4 py-2.5 cursor-pointer whitespace-nowrap"
              >
                <BarChart3 className="w-4 h-4" />
                Refresh Analysis
              </button>
              <button
                type="button"
                onClick={() => onNavigate('explainability')}
                className="neo-btn inline-flex items-center gap-2 bg-white text-black font-mono text-xs font-bold uppercase tracking-wider px-4 py-2.5 cursor-pointer whitespace-nowrap"
              >
                03 SHAP Analysis
                <ArrowRight className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* Dataset Scope Filter Bar: Whole Dataset | Attack Only | Benign Only */}
          <div className="pt-5 border-t border-dotted border-black flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="font-mono text-xs font-bold uppercase tracking-wider text-black">
              Filter Overview Data:
            </div>
            <div
              className="grid grid-cols-3 border-2 border-black bg-white w-full sm:w-auto"
              role="group"
              aria-label="Filter overview dataset scope"
            >
              <button
                type="button"
                onClick={() => setDatasetFilter('all')}
                className={`px-4 py-2.5 font-mono text-xs font-bold uppercase tracking-wider cursor-pointer whitespace-nowrap border-r-2 border-black transition-colors ${
                  datasetFilter === 'all'
                    ? 'bg-[#4F38FF] text-white'
                    : 'bg-white text-black hover:bg-[#F2F0E6]'
                }`}
              >
                Whole Dataset ({totalFlows.toLocaleString()})
              </button>
              <button
                type="button"
                onClick={() => setDatasetFilter('attack')}
                className={`px-4 py-2.5 font-mono text-xs font-bold uppercase tracking-wider cursor-pointer whitespace-nowrap border-r-2 border-black transition-colors ${
                  datasetFilter === 'attack'
                    ? 'bg-[#FF3B30] text-black'
                    : 'bg-white text-black hover:bg-[#F2F0E6]'
                }`}
              >
                Attack Only ({attackFlows.toLocaleString()})
              </button>
              <button
                type="button"
                onClick={() => setDatasetFilter('benign')}
                className={`px-4 py-2.5 font-mono text-xs font-bold uppercase tracking-wider cursor-pointer whitespace-nowrap transition-colors ${
                  datasetFilter === 'benign'
                    ? 'bg-[#22C55E] text-black'
                    : 'bg-white text-black hover:bg-[#F2F0E6]'
                }`}
              >
                Benign Only ({normalFlows.toLocaleString()})
              </button>
            </div>
          </div>
        </section>
      </div>

      {/* Automated Insights Section */}
      <section className="bg-white border-2 border-black neo-shadow grid grid-cols-1 lg:grid-cols-12">
        <div
          className={`lg:col-span-4 p-6 border-b-2 lg:border-b-0 lg:border-r-2 border-black flex flex-col justify-between ${
            datasetFilter === 'benign' || attackFlows === 0
              ? 'bg-[#22C55E] text-black'
              : 'bg-[#C1FF00] text-black'
          }`}
        >
          <div className="flex items-center justify-between">
            <span className="font-mono text-xs font-bold uppercase tracking-wider">
              Automated Insights · Dominant Signal
            </span>
            {datasetFilter !== 'benign' && attackFlows > 0 ? (
              <ShieldAlert className="w-5 h-5 text-black" />
            ) : (
              <ShieldCheck className="w-5 h-5 text-black" />
            )}
          </div>
          <div className="my-4">
            <div className="text-3xl font-black tracking-tight leading-tight">
              {insights.dominantThreat}
            </div>
            {insights.dominantCount > 0 && (
              <div className="mt-1.5 font-mono text-xs font-bold tabular-nums">
                {insights.dominantCount.toLocaleString()} FLOWS · {insights.dominantShare}% SHARE
              </div>
            )}
          </div>
          <div className="pt-3 border-t border-dotted border-black font-mono text-xs font-bold">
            TOP SHAP DRIVER: {insights.topDriver}
          </div>
        </div>

        <div className="lg:col-span-8 p-6 flex flex-col justify-center space-y-3">
          <div className="font-mono text-xs font-bold uppercase tracking-wider text-[#4F38FF]">
            Executive Telemetry Summary
          </div>
          <ul className="space-y-2.5 text-sm text-black leading-relaxed">
            {insights.summaryLines.map((line, idx) => (
              <li key={idx} className="flex items-start gap-3">
                <span className="font-mono text-xs font-bold bg-black text-[#C1FF00] px-1.5 py-0.5 mt-0.5 shrink-0">
                  0{idx + 1}
                </span>
                <span>{line}</span>
              </li>
            ))}
          </ul>
        </div>
      </section>

      {/* Traffic Analysis Summary: 4 Large High-Contrast Metric Boxes */}
      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
        <button
          type="button"
          onClick={() => setDatasetFilter('all')}
          className={`text-left bg-white border-2 border-black neo-shadow p-6 text-black cursor-pointer transition-transform hover:-translate-y-0.5 ${
            datasetFilter === 'all' ? 'ring-2 ring-black ring-offset-2 ring-offset-[#F2F0E6]' : ''
          }`}
        >
          <div className="font-mono text-xs font-bold uppercase tracking-wider text-black/70">
            Total Flows
          </div>
          <div className="mt-2 text-3xl sm:text-4xl font-black font-mono tabular-nums tracking-tight break-all">
            {totalFlows.toLocaleString()}
          </div>
          <div className="mt-3 pt-2.5 border-t border-dotted border-black font-mono text-xs">
            WHOLE DATASET SCOPE
          </div>
        </button>

        <button
          type="button"
          onClick={() => setDatasetFilter('attack')}
          className={`text-left bg-[#FF3B30] border-2 border-black neo-shadow p-6 text-black cursor-pointer transition-transform hover:-translate-y-0.5 ${
            datasetFilter === 'attack' ? 'ring-2 ring-black ring-offset-2 ring-offset-[#F2F0E6]' : ''
          }`}
        >
          <div className="font-mono text-xs font-bold uppercase tracking-wider">
            Attack Flows
          </div>
          <div className="mt-2 text-3xl sm:text-4xl font-black font-mono tabular-nums tracking-tight break-all">
            {attackFlows.toLocaleString()}
          </div>
          <div className="mt-3 pt-2.5 border-t border-dotted border-black font-mono text-xs font-bold">
            CLICK TO FILTER ATTACKS
          </div>
        </button>

        <button
          type="button"
          onClick={() => setDatasetFilter('benign')}
          className={`text-left bg-[#22C55E] border-2 border-black neo-shadow p-6 text-black cursor-pointer transition-transform hover:-translate-y-0.5 ${
            datasetFilter === 'benign' ? 'ring-2 ring-black ring-offset-2 ring-offset-[#F2F0E6]' : ''
          }`}
        >
          <div className="font-mono text-xs font-bold uppercase tracking-wider">
            Normal Flows
          </div>
          <div className="mt-2 text-3xl sm:text-4xl font-black font-mono tabular-nums tracking-tight break-all">
            {normalFlows.toLocaleString()}
          </div>
          <div className="mt-3 pt-2.5 border-t border-dotted border-black font-mono text-xs font-bold">
            CLICK TO FILTER BENIGN
          </div>
        </button>

        <div className="bg-[#4F38FF] border-2 border-black neo-shadow p-6 text-white">
          <div className="font-mono text-xs font-bold uppercase tracking-wider text-[#C1FF00]">
            Threat Rate
          </div>
          <div className="mt-2 text-3xl sm:text-4xl font-black font-mono tabular-nums tracking-tight">
            {threatRate.toFixed(1)}%
          </div>
          <div className="mt-3 pt-2.5 border-t border-dotted border-white/50 font-mono text-xs text-white/90">
            MALICIOUS TRAFFIC SHARE
          </div>
        </div>
      </section>

      {/* Recharts Visualizations: Donut Chart + Horizontal Attack Type Bar Chart + Category Pie Chart */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* 1. Donut Chart: Normal vs ATTACK Traffic */}
        <div className="lg:col-span-4 bg-white border-2 border-black neo-shadow p-6 flex flex-col justify-between">
          <div className="pb-3 border-b border-dotted border-black">
            <div className="font-mono text-xs font-bold uppercase tracking-wider text-black">
              Normal vs ATTACK Traffic
            </div>
            <p className="text-xs text-black/70 mt-0.5">
              Donut split ({scopedTotal.toLocaleString()} flows in view)
            </p>
          </div>

          <div className="h-60 w-full mt-4 relative">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={donutData}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={56}
                  outerRadius={88}
                  stroke="#000000"
                  strokeWidth={2}
                  isAnimationActive={false}
                >
                  {donutData.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#FFFFFF',
                    border: '2px solid #000000',
                    borderRadius: '0px',
                    fontFamily: 'Space Mono, monospace',
                    fontSize: '12px',
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
            <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-2xl font-black font-mono tabular-nums text-black">
                {datasetFilter === 'benign' ? '100%' : `${scopedThreatPct.toFixed(0)}%`}
              </span>
              <span className="font-mono text-[10px] font-bold uppercase text-black/70">
                {datasetFilter === 'benign' ? 'BENIGN' : 'ATTACK'}
              </span>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3 pt-3 border-t border-black font-mono text-xs">
            <div className="flex items-center justify-between border border-black px-2.5 py-1.5 bg-[#22C55E]">
              <span className="font-bold">NORMAL</span>
              <span className="font-bold tabular-nums">
                {scopedTotal > 0 ? ((scopedBenignCount / scopedTotal) * 100).toFixed(1) : '0.0'}%
              </span>
            </div>
            <div className="flex items-center justify-between border border-black px-2.5 py-1.5 bg-[#FF3B30]">
              <span className="font-bold">ATTACK</span>
              <span className="font-bold tabular-nums">{scopedThreatPct.toFixed(1)}%</span>
            </div>
          </div>
        </div>

        {/* 2. Horizontal Bar Chart: Flow Count by Attack Type */}
        <div className="lg:col-span-4 bg-white border-2 border-black neo-shadow p-6 flex flex-col justify-between">
          <div className="pb-3 border-b border-dotted border-black">
            <div className="font-mono text-xs font-bold uppercase tracking-wider text-black">
              Flow Count by Attack Type
            </div>
            <p className="text-xs text-black/70 mt-0.5">
              {datasetFilter === 'benign'
                ? 'Benign cleared flow volume'
                : 'Stage 2 Multiclass counts (DoS Hulk, PortScan, DDoS)'}
            </p>
          </div>

          {categoryBarData.length === 0 ? (
            <div className="my-auto py-12 text-center font-mono text-xs font-bold text-black/70 border border-dotted border-black bg-[#F2F0E6]">
              NO MATCHING FLOWS IN THIS FILTER
            </div>
          ) : (
            <div className="h-64 w-full mt-4">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={categoryBarData}
                  layout="vertical"
                  margin={{ top: 8, right: 20, left: 10, bottom: 8 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#000000" strokeOpacity={0.2} horizontal={false} />
                  <XAxis
                    type="number"
                    allowDecimals={false}
                    tick={{ fill: '#000000', fontSize: 11, fontFamily: 'Space Mono, monospace' }}
                    stroke="#000000"
                  />
                  <YAxis
                    type="category"
                    dataKey="name"
                    width={108}
                    tick={{ fill: '#000000', fontSize: 11, fontWeight: 700, fontFamily: 'Inter, sans-serif' }}
                    stroke="#000000"
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#FFFFFF',
                      border: '2px solid #000000',
                      borderRadius: '0px',
                      fontFamily: 'Space Mono, monospace',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="count" stroke="#000000" strokeWidth={1.5} radius={[0, 0, 0, 0]} isAnimationActive={false}>
                    {categoryBarData.map((entry, idx) => (
                      <Cell
                        key={entry.name}
                        fill={entry.name === 'BENIGN' ? '#22C55E' : PIE_COLORS[idx % PIE_COLORS.length]}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        {/* 3. Pie Chart: Category Distribution Pie */}
        <div className="lg:col-span-4 bg-white border-2 border-black neo-shadow p-6 flex flex-col justify-between">
          <div className="pb-3 border-b border-dotted border-black">
            <div className="font-mono text-xs font-bold uppercase tracking-wider text-black">
              Category Distribution Pie
            </div>
            <p className="text-xs text-black/70 mt-0.5">
              Proportional breakdown across active scope
            </p>
          </div>

          {categoryPieData.length === 0 ? (
            <div className="my-auto py-12 text-center font-mono text-xs font-bold text-black/70 border border-dotted border-black bg-[#F2F0E6]">
              NO DATA IN CURRENT FILTER
            </div>
          ) : (
            <>
              <div className="h-52 w-full mt-3">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={categoryPieData}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      outerRadius={82}
                      stroke="#000000"
                      strokeWidth={2}
                      isAnimationActive={false}
                    >
                      {categoryPieData.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#FFFFFF',
                        border: '2px solid #000000',
                        borderRadius: '0px',
                        fontFamily: 'Space Mono, monospace',
                        fontSize: '12px',
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
              </div>

              <div className="mt-2 pt-3 border-t border-black grid grid-cols-1 gap-1.5 font-mono text-[11px]">
                {categoryPieData.slice(0, 5).map((entry) => (
                  <div key={entry.name} className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-2 min-w-0">
                      <span
                        className="w-3 h-3 border border-black shrink-0"
                        style={{ backgroundColor: entry.color }}
                      />
                      <span className="font-bold text-black truncate">{entry.name}</span>
                    </span>
                    <span className="font-bold tabular-nums text-black shrink-0">
                      {entry.value.toLocaleString()} ({scopedTotal > 0 ? ((entry.value / scopedTotal) * 100).toFixed(0) : 0}%)
                    </span>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>
      </section>

      {/* Top Risk Table: Top Risk Traffic Records sorted by Attack Probability with Progress Bars */}
      <section>
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="inline-block bg-black text-[#C1FF00] font-mono text-xs font-bold uppercase tracking-wider px-3 py-1">
            Top Risk Traffic Records ({topRiskRecords.length} Shown)
          </div>
          <span className="font-mono text-xs font-bold text-black/75">
            SORTED BY ATTACK PROBABILITY · CLICK ROW TO INSPECT
          </span>
        </div>

        <div className="bg-white border-2 border-black neo-shadow overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b-2 border-black bg-[#F2F0E6] font-mono text-xs font-bold uppercase">
                <th className="py-3 px-4 border-r border-dotted border-black">Row</th>
                <th className="py-3 px-4 border-r border-dotted border-black">Verdict</th>
                <th className="py-3 px-4 border-r border-dotted border-black">Threat Category</th>
                <th className="py-3 px-4 text-right border-r border-dotted border-black">Dest Port</th>
                <th className="py-3 px-4 text-right border-r border-dotted border-black">Flow Packets/s</th>
                <th className="py-3 px-4 min-w-[220px]">Attack Confidence</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-black font-mono text-xs">
              {topRiskRecords.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 px-4 text-center text-black/70">
                    No records match the current filter.
                  </td>
                </tr>
              ) : (
                topRiskRecords.map((rec) => {
                  const pct = Math.round(rec.attack_probability * 1000) / 10;
                  const isAttack = rec.binary_prediction === 'ATTACK';
                  return (
                    <tr
                      key={rec.row_index}
                      onClick={() => onInspectRow(rec.row_index)}
                      className="hover:bg-[#F2F0E6] cursor-pointer transition-colors"
                    >
                      <td className="py-3 px-4 font-bold tabular-nums border-r border-dotted border-black">
                        #{rec.row_index.toLocaleString()}
                      </td>
                      <td className="py-3 px-4 font-bold border-r border-dotted border-black">
                        <span
                          className={`inline-block px-2 py-0.5 border border-black ${
                            isAttack ? 'bg-[#FF3B30] text-black' : 'bg-[#22C55E] text-black'
                          }`}
                        >
                          {rec.binary_prediction}
                        </span>
                      </td>
                      <td className="py-3 px-4 font-sans font-bold text-black border-r border-dotted border-black whitespace-nowrap">
                        {rec.threat_category ?? 'Normal Traffic'}
                      </td>
                      <td className="py-3 px-4 text-right tabular-nums border-r border-dotted border-black">
                        {rec.flow?.features['Destination Port'] ?? 0}
                      </td>
                      <td className="py-3 px-4 text-right tabular-nums border-r border-dotted border-black">
                        {(rec.flow?.features['Flow Packets/s'] ?? 0).toLocaleString(undefined, {
                          maximumFractionDigits: 1,
                        })}
                      </td>
                      <td className="py-3 px-4">
                        <div className="flex items-center gap-3">
                          <div className="flex-1 h-4 bg-[#F2F0E6] border border-black">
                            <div
                              className="h-full border-r border-black"
                              style={{
                                width: `${Math.max(2, pct)}%`,
                                backgroundColor: isAttack ? '#FF3B30' : '#22C55E',
                              }}
                            />
                          </div>
                          <span className="w-14 text-right font-bold tabular-nums text-black">
                            {pct.toFixed(1)}%
                          </span>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      <div className="flex justify-end">
        <button
          type="button"
          onClick={() => onNavigate('explainability')}
          className="neo-btn inline-flex items-center gap-2 bg-white text-black font-mono text-xs font-bold uppercase px-5 py-3 cursor-pointer"
        >
          03 Open SHAP Explainability
          <ArrowRight className="w-4 h-4" />
        </button>
      </div>
    </div>
  );
}
