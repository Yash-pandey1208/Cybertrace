import { useEffect, useState } from 'react';
import { Menu, X } from 'lucide-react';
import { ExplainabilityView } from './components/ExplainabilityView';
import { HomeView } from './components/HomeView';
import { ResultsView } from './components/ResultsView';
import {
  SAMPLE_FLOWS,
  runLocalBatchSimulation,
  runLocalCascadeSimulation,
  type BatchAnalysisResult,
  type FlowRecord,
  type PredictionResult,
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

  // Shared dataset, batch analytics, and row-level SHAP state
  const [flows, setFlows] = useState<FlowRecord[]>(SAMPLE_FLOWS);
  const [sourceName, setSourceName] = useState<string>('built_in_cicids2017_flows.csv');
  const [matchedCols, setMatchedCols] = useState<number>(65);
  const [selectedRow, setSelectedRow] = useState<number>(1);
  const [prediction, setPrediction] = useState<PredictionResult | null>(null);
  const [batchAnalysis, setBatchAnalysis] = useState<BatchAnalysisResult | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [isBatchLoading, setIsBatchLoading] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const runClassification = (rowIdx: number, flowList: FlowRecord[] = flows) => {
    const target = flowList[rowIdx];
    if (!target) return;

    setIsLoading(true);
    setErrorMessage(null);
    const sim = runLocalCascadeSimulation(target.features);
    setPrediction(sim);
    setIsLoading(false);
  };

  const runBatchAnalysis = (flowList: FlowRecord[] = flows) => {
    if (flowList.length === 0) return;

    setIsBatchLoading(true);
    setErrorMessage(null);
    const batchSim = runLocalBatchSimulation(flowList);
    setBatchAnalysis(batchSim);
    setIsBatchLoading(false);
  };

  useEffect(() => {
    runBatchAnalysis(SAMPLE_FLOWS);
    runClassification(1, SAMPLE_FLOWS);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleSelectRow = (rowIdx: number) => {
    setSelectedRow(rowIdx);
    runClassification(rowIdx, flows);
  };

  const handleFlowsLoaded = (nextFlows: FlowRecord[], nextSource: string, nextMatched: number) => {
    setFlows(nextFlows);
    setSourceName(nextSource);
    setMatchedCols(nextMatched);
    setSelectedRow(0);
    setBatchAnalysis(null);
    runClassification(0, nextFlows);
  };

  const handleSelectTab = (tab: NavTab) => {
    setActiveTab(tab);
    setMobileMenuOpen(false);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  return (
    <div className="min-h-screen neon-grid-bg text-black flex flex-col">
      {/* Sharp Rectangular Neon Grid Top Bar — Exactly 3 Tabs in Exact Order, No Code/Deploy or ZIP */}
      <header className="sticky top-0 z-30 bg-[#F2F0E6]/95 backdrop-blur-xs border-b-2 border-black">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-6">
          {/* Zone 1: Brand Wordmark */}
          <button
            type="button"
            onClick={() => handleSelectTab('analyze')}
            className="text-lg font-black tracking-tighter text-black uppercase whitespace-nowrap shrink-0 cursor-pointer"
          >
            ThreatTrace
          </button>

          {/* Zone 2: Exact 3 Sharp Rectangular Navigation Tabs */}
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
            flows={flows}
            sourceName={sourceName}
            matchedCols={matchedCols}
            selectedRow={selectedRow}
            prediction={prediction}
            batchAnalysis={batchAnalysis}
            isBatchLoading={isBatchLoading}
            isLoading={isLoading}
            errorMessage={errorMessage}
            onFlowsLoaded={handleFlowsLoaded}
            onAnalyzeDataset={() => runBatchAnalysis(flows)}
            onSelectRow={handleSelectRow}
            onError={setErrorMessage}
            onOpenOverview={() => handleSelectTab('overview')}
          />
        )}

        {activeTab === 'overview' && (
          <HomeView
            flows={flows}
            batchAnalysis={batchAnalysis}
            onAnalyzeDataset={() => runBatchAnalysis(flows)}
            onInspectRow={(rowIdx) => {
              setSelectedRow(rowIdx);
              setActiveTab('analyze');
              runClassification(rowIdx, flows);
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
            onAnalyzeDataset={() => runBatchAnalysis(flows)}
            onBackToAnalyze={() => handleSelectTab('analyze')}
          />
        )}
      </main>
    </div>
  );
}
