import { useMemo, useRef, useState, type ChangeEvent, type DragEvent } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  ChevronLeft,
  ChevronRight,
  Download,
  Upload,
} from 'lucide-react';
import {
  generateSampleCsv,
  type BatchAnalysisResult,
  type FlowRecord,
  type PredictionResult,
  type StreamProgress,
} from '../data/threatTraceSchema';

const ATTACK_EXPLANATIONS: Record<string, string> = {
  'DoS Hulk':
    'Sustained high-rate HTTP flood on port 80 with elevated backward packet length variance, large packet bursts, and abnormal flow inter-arrival timings designed to exhaust web server threads.',
  DDoS:
    'Volumetric distributed flooding characterized by massive packet rates (Flow Packets/s), high byte throughput, and minimal flow duration overwhelming target bandwidth.',
  PortScan:
    'Rapid probing across destination ports using tiny, short-lived packets with high SYN/RST ratios and near-zero payload length to map open services.',
  'SSH-Patator':
    'Repeated automated authentication attempts targeting SSH (port 22) showing repetitive short flows, elevated PSH/ACK flag density, and consistent handshake payload sizes.',
  'FTP-Patator':
    'Brute-force credential stuffing against FTP (port 21) producing bursty short-duration control connections with high PSH flag frequency.',
  'DoS GoldenEye':
    'Application-layer HTTP keep-alive exhaustion combining prolonged flow durations with repeated forward header bursts and elevated idle intervals.',
  'DoS slowloris':
    'Low-and-slow partial HTTP request attack holding connections open with extreme Flow Duration, high Flow IAT Max, and very low packet rates.',
  'DoS Slowhttptest':
    'Slow HTTP header/body drip attack keeping sockets occupied through long inter-arrival gaps and tiny forward payload segments.',
  Bot:
    'Automated command-and-control beaconing exhibiting periodic flow intervals, consistent packet lengths, and unusual outbound destination port activity.',
  'Web Attack - Brute Force':
    'Repeated HTTP login POST attempts with uniform forward payload lengths and rapid server response cycles.',
  'Web Attack - XSS':
    'Crafted HTTP requests carrying injected script payloads resulting in anomalous forward packet sizes and PSH-flagged web traffic.',
  'Web Attack - Sql Injection':
    'Malformed web query payloads targeting database endpoints with distinctive forward packet length spikes and rapid error/data responses.',
  Infiltration:
    'Post-compromise lateral movement and internal scanning producing atypical internal byte ratios and prolonged bidirectional sessions.',
  Heartbleed:
    'Abnormal TLS heartbeat payload asymmetry where backward response bytes vastly exceed forward request lengths.',
};

function getAttackWhyReason(attackType: string): string {
  return (
    ATTACK_EXPLANATIONS[attackType] ??
    'Anomalous flow timing, packet-rate spikes, and irregular TCP flag distributions deviated strongly from baseline benign network behavior.'
  );
}

interface ResultsViewProps {
  hasDatasetStaged: boolean;
  totalStagedRows: number;
  flows: FlowRecord[];
  sourceName: string | null;
  matchedCols: number;
  selectedRow: number | null;
  prediction: PredictionResult | null;
  batchAnalysis: BatchAnalysisResult | null;
  isStaging: boolean;
  isBatchLoading: boolean;
  isLoading: boolean;
  progress: StreamProgress | null;
  errorMessage: string | null;
  onStageCsvFile: (file: File) => Promise<void>;
  onLoadSampleFlows: () => void;
  onAnalyzeDataset: () => void;
  onSelectRow: (rowId: number) => void;
  onOpenOverview: () => void;
}

const ROWS_PER_PAGE = 20;

export function ResultsView({
  hasDatasetStaged,
  totalStagedRows,
  flows,
  sourceName,
  matchedCols,
  selectedRow,
  prediction,
  batchAnalysis,
  isStaging,
  isBatchLoading,
  isLoading,
  progress,
  errorMessage,
  onStageCsvFile,
  onLoadSampleFlows,
  onAnalyzeDataset,
  onSelectRow,
  onOpenOverview,
}: ResultsViewProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [tablePage, setTablePage] = useState(0);

  const handleFileChange = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    setTablePage(0);
    await onStageCsvFile(file);
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  const handleDrop = async (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setIsDragging(false);
    const file = event.dataTransfer.files?.[0];
    if (file) {
      setTablePage(0);
      await onStageCsvFile(file);
    }
  };

  const handleDownloadTemplate = () => {
    const csv = generateSampleCsv();
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'threattrace_65_feature_template.csv';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const batchVerdictMap = useMemo(
    () => new Map((batchAnalysis?.row_results ?? []).map((r) => [r.row_index, r])),
    [batchAnalysis]
  );

  const totalPages = Math.max(1, Math.ceil(flows.length / ROWS_PER_PAGE));
  const safePage = Math.min(tablePage, totalPages - 1);
  const visibleFlows = flows.slice(safePage * ROWS_PER_PAGE, (safePage + 1) * ROWS_PER_PAGE);

  const isAnalyzed = Boolean(batchAnalysis);

  return (
    <div className="space-y-6">
      {/* Header & Electric Indigo Upload Block */}
      <div>
        <div className="inline-block bg-black text-[#C1FF00] font-mono text-xs font-bold uppercase tracking-wider px-3 py-1">
          01 Analyze Traffic
        </div>

        <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
          {/* Left Headline & Stark Action Buttons */}
          <div className="lg:col-span-7 bg-white border-2 border-black neo-shadow p-6 sm:p-8 flex flex-col justify-between">
            <div>
              <h1 className="text-3xl sm:text-5xl font-extrabold tracking-tight text-black leading-[1.03]">
                Trace every flow.
                <br />
                Name the threat.
              </h1>
            </div>

            <div className="mt-6 pt-5 border-t border-dotted border-black flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={handleDownloadTemplate}
                className="neo-btn inline-flex items-center gap-2 bg-white text-black font-mono text-xs font-bold uppercase px-4 py-2.5 cursor-pointer whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                CSV Template
              </button>
              <button
                type="button"
                onClick={() => {
                  setTablePage(0);
                  onLoadSampleFlows();
                }}
                disabled={isStaging || isBatchLoading}
                className="neo-btn inline-flex items-center gap-2 bg-[#C1FF00] text-black font-mono text-xs font-bold uppercase px-4 py-2.5 cursor-pointer whitespace-nowrap disabled:opacity-60"
              >
                Load Sample Flows
              </button>
            </div>
          </div>

          {/* Right Electric Indigo Upload Block */}
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragging(true);
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={(e) => void handleDrop(e)}
            onClick={() => {
              if (!isStaging && !isBatchLoading) fileInputRef.current?.click();
            }}
            role="button"
            tabIndex={0}
            onKeyDown={(e) => {
              if ((e.key === 'Enter' || e.key === ' ') && !isStaging && !isBatchLoading) {
                fileInputRef.current?.click();
              }
            }}
            className={`lg:col-span-5 bg-[#4F38FF] border-2 border-black neo-shadow p-6 sm:p-8 flex flex-col justify-between text-white cursor-pointer transition-colors ${
              isDragging ? 'bg-[#3B24E6]' : 'hover:bg-[#432CEB]'
            }`}
          >
            <input
              ref={fileInputRef}
              type="file"
              accept=".csv,text/csv"
              onChange={(e) => void handleFileChange(e)}
              className="hidden"
            />
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-xs font-bold uppercase tracking-wider text-[#C1FF00]">
                CSV Ingestion Block
              </span>
              <Upload className="w-5 h-5 text-[#C1FF00]" />
            </div>

            <div className="my-6 border-2 border-dashed border-white/75 p-5">
              <div className="text-2xl font-extrabold tracking-tight">
                {isStaging
                  ? 'Reading CSV...'
                  : hasDatasetStaged
                    ? `${totalStagedRows.toLocaleString()} rows loaded.`
                    : 'Drop a flow file.'}
              </div>
              <p className="mt-1.5 font-mono text-xs text-white/85">
                {isStaging && progress
                  ? `SCANNING ${progress.processedRows.toLocaleString()} ROWS (${progress.percent}%)`
                  : hasDatasetStaged
                    ? 'CLICK ANALYZE BELOW TO RUN FULL-DATASET DETECTION'
                    : 'CLICK OR DRAG 65-COLUMN CICIDS2017 .CSV HERE'}
              </p>
            </div>

            <div className="font-mono text-xs text-white/90 truncate">
              {sourceName
                ? `STAGED: ${sourceName} · ${totalStagedRows.toLocaleString()} ROWS (${matchedCols}/65 COLS)`
                : 'NO CSV UPLOADED YET'}
            </div>
          </div>
        </section>
      </div>

      {/* Error Banner */}
      {errorMessage && (
        <div className="bg-[#FF3B30] border-2 border-black neo-shadow p-4 flex items-start gap-3 text-black">
          <AlertTriangle className="w-5 h-5 shrink-0 mt-0.5" />
          <div className="font-mono text-xs font-bold leading-relaxed">{errorMessage}</div>
        </div>
      )}

      {/* Bold ANALYZE Action Button (Visible & enabled once a CSV is uploaded/staged) */}
      {hasDatasetStaged && (
        <section className="space-y-4">
          <div className="flex flex-col items-center gap-3">
            <button
              type="button"
              onClick={onAnalyzeDataset}
              disabled={isBatchLoading || isStaging || totalStagedRows === 0}
              className="neo-btn w-full sm:w-auto min-w-[260px] bg-[#C1FF00] hover:bg-[#B2F000] text-black border-2 border-black neo-shadow py-3.5 px-12 text-xl sm:text-2xl font-black uppercase tracking-widest cursor-pointer transition-colors disabled:opacity-60"
            >
              {isBatchLoading
                ? progress
                  ? `ANALYZING ${progress.percent}%`
                  : 'ANALYZING...'
                : 'ANALYZE'}
            </button>

            {isBatchLoading && progress && (
              <div className="w-full max-w-md bg-white border-2 border-black p-3 space-y-2">
                <div className="flex justify-between font-mono text-xs font-bold text-black tabular-nums">
                  <span>PROCESSING FULL CSV</span>
                  <span>
                    {progress.processedRows.toLocaleString()} / {progress.totalRows.toLocaleString()} ROWS ({progress.percent}%)
                  </span>
                </div>
                <div className="h-3 w-full bg-[#F2F0E6] border border-black">
                  <div
                    className="h-full bg-[#4F38FF]"
                    style={{ width: `${Math.max(2, progress.percent)}%` }}
                  />
                </div>
              </div>
            )}
          </div>

          {/* Attack/Benign Counts + Highest Attack Type — Strictly rendered AFTER clicking ANALYZE */}
          {batchAnalysis && (() => {
            const total = Math.max(batchAnalysis.total_rows, 1);
            const attackPct = ((batchAnalysis.attack_count / total) * 100).toFixed(1);
            const benignPct = ((batchAnalysis.benign_count / total) * 100).toFixed(1);

            const sortedAttacks = Object.entries(batchAnalysis.multiclass_distribution).sort(
              (a, b) => b[1] - a[1]
            );
            const highestAttack = sortedAttacks[0] ?? null;
            const highestAttackName = highestAttack?.[0] ?? null;
            const highestAttackCount = highestAttack?.[1] ?? 0;
            const highestAttackShare =
              batchAnalysis.attack_count > 0
                ? ((highestAttackCount / batchAnalysis.attack_count) * 100).toFixed(1)
                : '0.0';
            const topAttackDrivers = batchAnalysis.global_shap_attack_only.slice(0, 3);

            return (
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                {/* Left Card: Number of Attack & Benign Flows */}
                <div className="bg-white border-2 border-black neo-shadow p-6 flex flex-col justify-between gap-5">
                  <div className="flex items-start justify-between gap-3 pb-3 border-b border-dotted border-black">
                    <div>
                      <h3 className="font-mono text-xs font-bold uppercase tracking-wider text-black">
                        Attack vs Benign Flow Counts
                      </h3>
                      <p className="text-xs text-black/70 mt-0.5">
                        Stage 1 binary detection tally across entire uploaded CSV
                      </p>
                    </div>
                    <span className="font-mono text-xs font-bold bg-[#F2F0E6] border border-black px-2 py-0.5 tabular-nums">
                      TOTAL: {batchAnalysis.total_rows.toLocaleString()}
                    </span>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div className="bg-[#FF3B30] border-2 border-black p-5 text-black flex flex-col justify-between">
                      <div className="font-mono text-xs font-bold uppercase tracking-wider">
                        No. of Attacks
                      </div>
                      <div className="mt-3 text-4xl sm:text-5xl font-black font-mono tabular-nums leading-none break-all">
                        {batchAnalysis.attack_count.toLocaleString()}
                      </div>
                      <div className="mt-4 pt-2.5 border-t border-black font-mono text-xs font-bold tabular-nums">
                        {attackPct}% OF DATASET
                      </div>
                    </div>

                    <div className="bg-[#C1FF00] border-2 border-black p-5 text-black flex flex-col justify-between">
                      <div className="font-mono text-xs font-bold uppercase tracking-wider">
                        No. of Benign
                      </div>
                      <div className="mt-3 text-4xl sm:text-5xl font-black font-mono tabular-nums leading-none break-all">
                        {batchAnalysis.benign_count.toLocaleString()}
                      </div>
                      <div className="mt-4 pt-2.5 border-t border-black font-mono text-xs font-bold tabular-nums">
                        {benignPct}% OF DATASET
                      </div>
                    </div>
                  </div>

                  {/* Proportional Split Strip */}
                  <div className="space-y-1.5">
                    <div className="h-4 w-full border-2 border-black bg-[#F2F0E6] flex overflow-hidden">
                      {batchAnalysis.attack_count > 0 && (
                        <div
                          className="h-full bg-[#FF3B30] border-r border-black"
                          style={{ width: `${attackPct}%` }}
                        />
                      )}
                      {batchAnalysis.benign_count > 0 && (
                        <div
                          className="h-full bg-[#C1FF00]"
                          style={{ width: `${benignPct}%` }}
                        />
                      )}
                    </div>
                    <div className="flex justify-between font-mono text-[11px] font-bold text-black/80">
                      <span>
                        ATTACK: {batchAnalysis.attack_count.toLocaleString()} ({attackPct}%)
                      </span>
                      <span>
                        BENIGN: {batchAnalysis.benign_count.toLocaleString()} ({benignPct}%)
                      </span>
                    </div>
                  </div>
                </div>

                {/* Right Card: Highest Attack Type, Count & Forensic Why */}
                <div className="bg-white border-2 border-black neo-shadow p-6 flex flex-col justify-between gap-4">
                  <div className="flex items-start justify-between gap-3 pb-3 border-b border-dotted border-black">
                    <div>
                      <h3 className="font-mono text-xs font-bold uppercase tracking-wider text-black">
                        Highest Attack Type &amp; Forensic Reason
                      </h3>
                      <p className="text-xs text-black/70 mt-0.5">
                        Dominant Stage 2 threat category, volume, and why it was flagged
                      </p>
                    </div>
                    <span className="font-mono text-xs font-bold bg-[#F2F0E6] border border-black px-2 py-0.5 tabular-nums">
                      {highestAttackName ? `${highestAttackCount.toLocaleString()} FLOWS` : '0 ATTACKS'}
                    </span>
                  </div>

                  {highestAttackName ? (
                    <>
                      <div className="bg-[#4F38FF] border-2 border-black p-4 text-white flex flex-col sm:flex-row sm:items-end justify-between gap-3">
                        <div>
                          <div className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#C1FF00]">
                            Highest Attack Type
                          </div>
                          <div className="mt-1 text-2xl sm:text-3xl font-black tracking-tight leading-tight">
                            {highestAttackName}
                          </div>
                        </div>
                        <div className="sm:text-right shrink-0">
                          <div className="text-3xl sm:text-4xl font-black font-mono tabular-nums leading-none text-[#C1FF00]">
                            {highestAttackCount.toLocaleString()}
                          </div>
                          <div className="mt-1 font-mono text-[11px] font-bold uppercase text-white/90">
                            {highestAttackShare}% OF ATTACKS
                          </div>
                        </div>
                      </div>

                      <div className="bg-[#F2F0E6] border-2 border-black p-4 space-y-2.5">
                        <div className="font-mono text-xs font-bold uppercase tracking-wider text-black">
                          Why This Attack Was Flagged
                        </div>
                        <p className="text-xs sm:text-sm text-black leading-relaxed">
                          {getAttackWhyReason(highestAttackName)}
                        </p>
                        {topAttackDrivers.length > 0 && (
                          <div className="pt-2 border-t border-dotted border-black">
                            <div className="font-mono text-[11px] font-bold uppercase text-black/70 mb-1.5">
                              Top SHAP Drivers
                            </div>
                            <div className="flex flex-wrap gap-1.5">
                              {topAttackDrivers.map((d) => (
                                <span
                                  key={d.feature}
                                  className="font-mono text-[11px] font-bold bg-white border border-black px-2 py-0.5 text-black"
                                >
                                  {d.feature} ({d.mean_abs_shap.toFixed(2)})
                                </span>
                              ))}
                            </div>
                          </div>
                        )}
                      </div>
                    </>
                  ) : (
                    <div className="my-auto bg-[#C1FF00] border-2 border-black p-5 text-black space-y-2">
                      <div className="font-mono text-xs font-bold uppercase tracking-wider">
                        Highest Attack Type: None (0 Flows)
                      </div>
                      <p className="text-sm font-medium leading-relaxed">
                        All {batchAnalysis.total_rows.toLocaleString()} uploaded flows cleared Stage 1 binary gating as BENIGN traffic with no malicious packet-rate, port-scan, or TCP flag anomalies detected.
                      </p>
                    </div>
                  )}
                </div>
              </div>
            );
          })()}
        </section>
      )}

      {/* Flow Data Table & Row Verdict Banners — Strictly rendered AFTER clicking ANALYZE */}
      {isAnalyzed && batchAnalysis && (
        <>
          <section>
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div className="inline-block bg-black text-white font-mono text-xs font-bold uppercase tracking-wider px-3 py-1">
                Flow Dataframe ({batchAnalysis.total_rows.toLocaleString()} Total Rows Analyzed
                {flows.length < batchAnalysis.total_rows
                  ? ` · Inspecting ${flows.length} Representative Rows`
                  : ''}
                )
              </div>
              <span className="font-mono text-xs font-bold text-black/75">
                CLICK ANY ROW FOR ROW-LEVEL VERDICT
              </span>
            </div>

            <div className="bg-white border-2 border-black neo-shadow overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b-2 border-black bg-[#F2F0E6] font-mono text-xs font-bold uppercase">
                    <th className="py-2.5 px-3 border-r border-dotted border-black">Row</th>
                    <th className="py-2.5 px-3 border-r border-dotted border-black">Context</th>
                    <th className="py-2.5 px-3 border-r border-dotted border-black">Verdict</th>
                    <th className="py-2.5 px-3 text-right border-r border-dotted border-black">Dest Port</th>
                    <th className="py-2.5 px-3 text-right border-r border-dotted border-black">Duration (us)</th>
                    <th className="py-2.5 px-3 text-right border-r border-dotted border-black">Fwd / Bwd</th>
                    <th className="py-2.5 px-3 text-right border-r border-dotted border-black">Pkts/s</th>
                    <th className="py-2.5 px-3 text-right">Bytes/s</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-black font-mono text-xs">
                  {visibleFlows.map((row) => {
                    const isSelected = row.id === selectedRow;
                    const batchRow = batchVerdictMap.get(row.id);
                    return (
                      <tr
                        key={row.id}
                        onClick={() => onSelectRow(row.id)}
                        className={`cursor-pointer transition-colors ${
                          isSelected ? 'bg-[#C1FF00] text-black font-bold' : 'hover:bg-[#F2F0E6] text-black'
                        }`}
                      >
                        <td className="py-2.5 px-3 tabular-nums border-r border-dotted border-black">
                          #{row.id.toLocaleString()}
                        </td>
                        <td className="py-2.5 px-3 font-sans font-bold whitespace-nowrap border-r border-dotted border-black">
                          {row.labelHint || `CSV Flow #${row.id.toLocaleString()}`}
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap border-r border-dotted border-black font-bold">
                          {batchRow?.binary_prediction === 'ATTACK' ? (
                            <span className="text-[#DC2626]">
                              ATTACK · {batchRow.threat_category}
                            </span>
                          ) : (
                            <span className="text-black">BENIGN</span>
                          )}
                        </td>
                        <td className="py-2.5 px-3 text-right tabular-nums border-r border-dotted border-black">
                          {row.features['Destination Port']}
                        </td>
                        <td className="py-2.5 px-3 text-right tabular-nums border-r border-dotted border-black">
                          {row.features['Flow Duration'].toLocaleString()}
                        </td>
                        <td className="py-2.5 px-3 text-right tabular-nums border-r border-dotted border-black">
                          {row.features['Total Fwd Packets']}/{row.features['Total Backward Packets']}
                        </td>
                        <td className="py-2.5 px-3 text-right tabular-nums border-r border-dotted border-black">
                          {row.features['Flow Packets/s'].toLocaleString(undefined, { maximumFractionDigits: 1 })}
                        </td>
                        <td className="py-2.5 px-3 text-right tabular-nums">
                          {row.features['Flow Bytes/s'].toLocaleString(undefined, { maximumFractionDigits: 1 })}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>

              {totalPages > 1 && (
                <div className="border-t-2 border-black bg-[#F2F0E6] px-4 py-2.5 flex items-center justify-between font-mono text-xs font-bold">
                  <span className="tabular-nums">
                    PAGE {safePage + 1} OF {totalPages}
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setTablePage((p) => Math.max(0, p - 1))}
                      disabled={safePage === 0}
                      className="neo-btn inline-flex items-center gap-1 bg-white text-black px-2.5 py-1 cursor-pointer disabled:opacity-40"
                    >
                      <ChevronLeft className="w-3.5 h-3.5" />
                      PREV
                    </button>
                    <button
                      type="button"
                      onClick={() => setTablePage((p) => Math.min(totalPages - 1, p + 1))}
                      disabled={safePage >= totalPages - 1}
                      className="neo-btn inline-flex items-center gap-1 bg-white text-black px-2.5 py-1 cursor-pointer disabled:opacity-40"
                    >
                      NEXT
                      <ChevronRight className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              )}
            </div>
          </section>

          {/* Row-Level High-Contrast Verdict Banners */}
          {isLoading && (
            <div className="bg-white border-2 border-black p-6 font-mono text-xs font-bold uppercase">
              Executing row-level two-stage XGBoost inference...
            </div>
          )}

          {!isLoading && prediction && selectedRow !== null && (
            <section className="space-y-4">
              {prediction.binary_prediction === 'ATTACK' ? (
                <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
                  <div className="lg:col-span-7 bg-[#FF3B30] border-2 border-black neo-shadow p-6 text-black">
                    <div className="font-mono text-xs font-bold uppercase tracking-wider">
                      Stage 1 Binary Verdict · Row #{selectedRow.toLocaleString()}
                    </div>
                    <h2 className="mt-2 text-2xl sm:text-3xl font-black tracking-tight">
                      ATTACK — Malicious Intrusion Detected
                    </h2>
                    <div className="mt-4 pt-3 border-t border-black font-mono text-xs font-bold tabular-nums flex flex-wrap gap-x-4 gap-y-1">
                      <span>ATTACK: {(prediction.attack_probability * 100).toFixed(2)}%</span>
                      <span>·</span>
                      <span>BENIGN: {(prediction.benign_probability * 100).toFixed(2)}%</span>
                      <span>·</span>
                      <span>LATENCY: {prediction.latency_ms} ms</span>
                    </div>
                  </div>

                  <div className="lg:col-span-5 bg-[#4F38FF] border-2 border-black neo-shadow p-6 text-white flex flex-col justify-between">
                    <div>
                      <div className="font-mono text-xs font-bold uppercase tracking-wider text-[#C1FF00]">
                        Stage 2 Multiclass Classification
                      </div>
                      <div className="mt-2 text-3xl font-black tracking-tight">
                        {prediction.threat_category ?? 'Unclassified'}
                      </div>
                      {prediction.threat_confidence !== null && (
                        <div className="mt-2 font-mono text-xs font-bold tabular-nums">
                          CONFIDENCE: {(prediction.threat_confidence * 100).toFixed(2)}%
                        </div>
                      )}
                    </div>

                    {prediction.top_class_probabilities.length > 0 && (
                      <div className="mt-4 pt-3 border-t border-dotted border-white/60 space-y-1 font-mono text-xs">
                        {prediction.top_class_probabilities.slice(0, 3).map((cls) => (
                          <div key={cls.label} className="flex justify-between">
                            <span>{cls.label}</span>
                            <span className="tabular-nums">{(cls.probability * 100).toFixed(2)}%</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              ) : (
                <div className="bg-[#C1FF00] border-2 border-black neo-shadow p-6 text-black">
                  <div className="font-mono text-xs font-bold uppercase tracking-wider">
                    Stage 1 Binary Verdict · Row #{selectedRow.toLocaleString()} · Multiclass Skipped
                  </div>
                  <h2 className="mt-2 text-2xl sm:text-3xl font-black tracking-tight">
                    BENIGN — Normal Network Traffic Cleared
                  </h2>
                  <div className="mt-4 pt-3 border-t border-black font-mono text-xs font-bold tabular-nums flex flex-wrap gap-x-4 gap-y-1">
                    <span>BENIGN: {(prediction.benign_probability * 100).toFixed(2)}%</span>
                    <span>·</span>
                    <span>ATTACK: {(prediction.attack_probability * 100).toFixed(2)}%</span>
                    <span>·</span>
                    <span>LATENCY: {prediction.latency_ms} ms</span>
                  </div>
                </div>
              )}

              <div className="flex justify-end">
                <button
                  type="button"
                  onClick={onOpenOverview}
                  className="neo-btn inline-flex items-center gap-2 bg-white text-black font-mono text-xs font-bold uppercase px-5 py-3 cursor-pointer"
                >
                  02 Open Security Overview
                  <ArrowRight className="w-4 h-4" />
                </button>
              </div>
            </section>
          )}
        </>
      )}
    </div>
  );
}
