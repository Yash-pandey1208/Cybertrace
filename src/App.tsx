import { useState } from 'react';
import { Menu, X } from 'lucide-react';
import { ExplainabilityView } from './components/ExplainabilityView';
import { HomeView } from './components/HomeView';
import { ResultsView } from './components/ResultsView';
import {
  SAMPLE_FLOWS,
  analyzeCsvFileStream,
  runLocalBatchSimulation,
  runLocalCascadeSimulation,
  stageCsvFile,
  type BatchAnalysisResult,
  type FlowRecord,
  type PredictionResult,
  type StreamProgress,
} from './data/threatTraceSchema';

type NavTab = 'analyze' | 'overview' | 'explainability';

const NAV_TABS: Array<{ id: NavTab; label: string }> = [
  { id: 'analyze', label: '01 Analyze Traffic' },
  { id: 'overview', label: '02 Overview' },
  { id: 'explainability', label: '03 Explainability' },
];

export default function App() {
  // Default landing page is 01 Analyze Traffic
  const [activeTab, setActiveTab] = useState<NavTab>('analyze');
  const [mobileMenuOpen, setMobileMenuOpen] = useState<boolean>(false);

  // Strict empty initial state: NO preloaded CSV, NO attack/benign counts, NO details shown
  // until the user uploads/loads a CSV AND clicks the ANALYZE button.
  const [stagedFile, setStagedFile] = useState<File | null>(null);
  const [stagedSampleFlows, setStagedSampleFlows] = useState<FlowRecord[] | null>(null);
  const [sourceName, setSourceName] = useState<string | null>(null);
  const [totalStagedRows, setTotalStagedRows] = useState<number>(0);
  const [matchedCols, setMatchedCols] = useState<number>(0);

  // Post-analysis state (strictly null / empty until ANALYZE finishes)
  const [flows, setFlows] = useState<FlowRecord[]>([]);
  const [selectedRow, setSelectedRow] = useState<number | null>(null);
  const [prediction, setPrediction] = useState<PredictionResult | null>(null);
  const [batchAnalysis, setBatchAnalysis] = useState<BatchAnalysisResult | null>(null);

  // Loading & streaming progress states
  const [isStaging, setIsStaging] = useState<boolean>(false);
  const [isBatchLoading, setIsBatchLoading] = useState<boolean>(false);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [progress, setProgress] = useState<StreamProgress | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const runClassification = (rowId: number, flowList: FlowRecord[] = flows) => {
    const target = flowList.find((f) => f.id === rowId);
    if (!target) return;

    setIsLoading(true);
    setErrorMessage(null);
    const sim = runLocalCascadeSimulation(target.features);
    setPrediction(sim);
    setIsLoading(false);
  };

  const handleStageCsvFile = async (file: File) => {
    setErrorMessage(null);
    setIsStaging(true);
    setProgress({ processedRows: 0, totalRows: 0, percent: 0 });

    // Clear previous analysis immediately when staging a new dataset
    setBatchAnalysis(null);
    setPrediction(null);
    setSelectedRow(null);
    setFlows([]);
    setStagedSampleFlows(null);
    setStagedFile(null);
    setSourceName(null);
    setTotalStagedRows(0);
    setMatchedCols(0);

    try {
      const staged = await stageCsvFile(file, (p) => setProgress(p));
      setStagedFile(file);
      setSourceName(staged.fileName);
      setTotalStagedRows(staged.totalRows);
      setMatchedCols(staged.matchedColumns);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Unable to parse uploaded CSV.');
    } finally {
      setIsStaging(false);
      setProgress(null);
    }
  };

  const handleLoadSampleFlows = () => {
    setErrorMessage(null);
    setStagedFile(null);
    setStagedSampleFlows(SAMPLE_FLOWS);
    setSourceName('sample_cicids2017_flows.csv');
    setTotalStagedRows(SAMPLE_FLOWS.length);
    setMatchedCols(65);

    // Keep results hidden until user clicks ANALYZE
    setFlows([]);
    setBatchAnalysis(null);
    setPrediction(null);
    setSelectedRow(null);
  };

  const handleAnalyzeDataset = async () => {
    if (!stagedFile && !stagedSampleFlows) return;

    setErrorMessage(null);
    setIsBatchLoading(true);
    setProgress({ processedRows: 0, totalRows: totalStagedRows, percent: 0 });

    try {
      if (stagedFile) {
        const result = await analyzeCsvFileStream(stagedFile, totalStagedRows, (p) =>
          setProgress(p)
        );
        setFlows(result.sampledFlows);
        setBatchAnalysis(result.batchAnalysis);
        setTotalStagedRows(result.batchAnalysis.total_rows);
        setMatchedCols(result.matchedColumns);

        if (result.sampledFlows.length > 0) {
          const firstRowId = result.sampledFlows[0].id;
          setSelectedRow(firstRowId);
          runClassification(firstRowId, result.sampledFlows);
        } else {
          setSelectedRow(null);
          setPrediction(null);
        }
      } else if (stagedSampleFlows) {
        const batchSim = runLocalBatchSimulation(stagedSampleFlows);
        setFlows(stagedSampleFlows);
        setBatchAnalysis(batchSim);

        if (stagedSampleFlows.length > 0) {
          const firstRowId = stagedSampleFlows[0].id;
          setSelectedRow(firstRowId);
          runClassification(firstRowId, stagedSampleFlows);
        }
      }
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : 'Failed to analyze uploaded CSV dataset.'
      );
    } finally {
      setIsBatchLoading(false);
      setProgress(null);
    }
  };

  const handleSelectRow = (rowId: number) => {
    setSelectedRow(rowId);
    runClassification(rowId, flows);
  };

  const handleSelectTab = (tab: NavTab) => {
    setActiveTab(tab);
    setMobileMenuOpen(false);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const hasDatasetStaged = Boolean(stagedFile || stagedSampleFlows);

  return (
    <div className="min-h-screen neon-grid-bg text-black flex flex-col">
      {/* Sharp Rectangular Neon Grid Top Bar — Exactly 3 Tabs in Exact Order */}
      <header className="sticky top-0 z-30 bg-[#F2F0E6]/95 backdrop-blur-xs border-b-2 border-black">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-6">
          {/* Brand Wordmark */}
          <button
            type="button"
            onClick={() => handleSelectTab('analyze')}
            className="text-lg font-black tracking-tighter text-black uppercase whitespace-nowrap shrink-0 cursor-pointer"
          >
            ThreatTrace
          </button>

          {/* Exact 3 Sharp Rectangular Navigation Tabs */}
          <nav
            className="hidden md:flex items-center border-[1.5px] border-black bg-white"
            aria-label="Primary navigation"
          >
            {NAV_TABS.map((tab, idx) => {
              const isActive = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => handleSelectTab(tab.id)}
                  className={`px-4 py-2 font-mono text-xs font-bold uppercase tracking-wider transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    idx < NAV_TABS.length - 1 ? 'border-r-[1.5px] border-black' : ''
                  } ${
                    isActive
                      ? 'bg-[#C1FF00] text-black'
                      : 'bg-white text-black hover:bg-[#F2F0E6]'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </nav>

          {/* Mobile Menu Trigger */}
          <button
            type="button"
            onClick={() => setMobileMenuOpen((prev) => !prev)}
            aria-label="Toggle navigation menu"
            className="md:hidden border-[1.5px] border-black bg-white p-2 text-black cursor-pointer shrink-0"
          >
            {mobileMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
          </button>
        </div>

        {/* Mobile Sharp Navigation Drawer */}
        {mobileMenuOpen && (
          <nav className="md:hidden border-t-2 border-black bg-white divide-y divide-black">
            {NAV_TABS.map((tab) => {
              const isActive = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => handleSelectTab(tab.id)}
                  className={`w-full text-left px-5 py-3.5 font-mono text-xs font-bold uppercase tracking-wider cursor-pointer ${
                    isActive ? 'bg-[#C1FF00] text-black' : 'bg-white text-black'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </nav>
        )}
      </header>

      <main className="flex-1 w-full max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8">
        {activeTab === 'analyze' && (
          <ResultsView
            hasDatasetStaged={hasDatasetStaged}
            totalStagedRows={totalStagedRows}
            flows={flows}
            sourceName={sourceName}
            matchedCols={matchedCols}
            selectedRow={selectedRow}
            prediction={prediction}
            batchAnalysis={batchAnalysis}
            isStaging={isStaging}
            isBatchLoading={isBatchLoading}
            isLoading={isLoading}
            progress={progress}
            errorMessage={errorMessage}
            onStageCsvFile={handleStageCsvFile}
            onLoadSampleFlows={handleLoadSampleFlows}
            onAnalyzeDataset={() => void handleAnalyzeDataset()}
            onSelectRow={handleSelectRow}
            onOpenOverview={() => handleSelectTab('overview')}
          />
        )}

        {activeTab === 'overview' && (
          <HomeView
            flows={flows}
            batchAnalysis={batchAnalysis}
            onAnalyzeDataset={() => void handleAnalyzeDataset()}
            onInspectRow={(rowId) => {
              setSelectedRow(rowId);
              setActiveTab('analyze');
              runClassification(rowId, flows);
            }}
            onNavigate={handleSelectTab}
          />
        )}

        {activeTab === 'explainability' && (
          <ExplainabilityView
            prediction={prediction}
            batchAnalysis={batchAnalysis}
            selectedRow={selectedRow}
            flows={flows}
            onSelectFlowRow={handleSelectRow}
            onBackToAnalyze={() => handleSelectTab('analyze')}
          />
        )}
      </main>
    </div>
  );
}
