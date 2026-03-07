import { useEffect, useMemo, useState, useRef } from "react";
import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import mermaid from "mermaid";
import {
  ShieldAlert, Minus, Square, X, FolderOpen, Cpu, Globe,
  History, Play, ChevronDown, RefreshCw, Download, Check
} from "lucide-react";

mermaid.initialize({
  startOnLoad: false,
  theme: "dark",
  securityLevel: "loose",
  fontFamily: '"Cascadia Code", "Fira Code", Consolas, monospace'
});

function MermaidGraph({ chart }: { chart: string }) {
  const [svgContent, setSvgContent] = useState<string>("");

  useEffect(() => {
    let active = true;
    const renderChart = async () => {
      try {
        const id = `mermaid-${Math.random().toString(36).substring(2, 9)}`;
        const { svg } = await mermaid.render(id, chart);
        if (active) setSvgContent(svg);
      } catch (err) {
        console.error("Mermaid Render Error", err);
      }
    };
    renderChart();

    return () => { active = false; };
  }, [chart]);

  return (
    <div
      style={{
        background: 'var(--s1)', padding: '16px', borderRadius: '8px',
        border: '1px solid var(--b)', overflowX: 'auto', marginBottom: '1.5em',
        display: 'flex', justifyContent: 'center'
      }}
      dangerouslySetInnerHTML={{ __html: svgContent }}
    />
  );
}


const ANALYSIS_PHASES = [
  "Scanning project structure",
  "Mapping topology and services",
  "Calculating risk propagation",
  "Evaluating attack paths",
  "Generating final output",
];

type AnalysisRequest = {
  projectPath: string;
  model: string;
  language: string;
  noAi: boolean;
};

type AnalysisResponse = {
  exitCode: number;
  transcript: string;
  durationMs: number;
  command: string[];
  workingDirectory: string;
};

type OllamaModel = {
  name: string;
  installed: boolean;
  size?: number;
};

type OllamaModelsPayload = {
  models: OllamaModel[];
  localAvailable: boolean;
  libraryAvailable: boolean;
};

export type SavedAnalysis = {
  id: string;
  projectPath: string;
  model: string;
  date: number;
  reportMarkdown: string;
  score: string;
  riskTier: string;
};

function extractOverview(t: string) {
  const v = (r: RegExp) => t.match(r)?.[1]?.trim() ?? "-";
  return {
    score: v(/(?:Overall score|Genel skor)\s*:\s*([^\n]+)/) || "-",
    riskTier: v(/(?:Risk tier|Risk seviyesi)\s*:\s*([^\n]+)/) || "-"
  };
}

function extractReport(t: string): string {
  const markers = ["-========", "== TEKNIK ANALIZ", "== TECHNICAL ANALYSIS",
    "- SECURITY RESILIENCE SCORE", "- GUVENLIK DAYANIKLILIK SKORU", "══ TEKNİK ANALİZ"];
  const idx = markers.map(m => t.indexOf(m)).filter(i => i >= 0).sort((a, b) => a - b)[0];
  return idx === undefined ? t : t.slice(idx).trim();
}

function formatBytes(size?: number) {
  if (!size || Number.isNaN(size)) return "";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = size;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  const digits = value >= 100 || unit === 0 ? 0 : 1;
  return `${value.toFixed(digits)} ${units[unit]}`;
}

export default function App() {
  const appWindow = getCurrentWindow();
  const [projectPath, setProjectPath] = useState("C:/Users/merte/Desktop/SRA");
  const [model, setModel] = useState("llama3.2");
  const [language, setLanguage] = useState("tr");
  const [noAi, setNoAi] = useState(false);

  const [isRunning, setIsRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [isMaximized, setIsMaximized] = useState(false);
  const [models, setModels] = useState<OllamaModel[]>([]);
  const [isModelsLoading, setIsModelsLoading] = useState(true);
  const [modelsError, setModelsError] = useState<string | null>(null);
  const [isLocalOllamaAvailable, setIsLocalOllamaAvailable] = useState(true);
  const [downloadingModel, setDownloadingModel] = useState<string | null>(null);
  const [isModelOpen, setIsModelOpen] = useState(false);
  const [runStartedAt, setRunStartedAt] = useState<number | null>(null);
  const [elapsedSeconds, setElapsedSeconds] = useState(0);

  // History state
  const [history, setHistory] = useState<SavedAnalysis[]>([]);
  const [activeAnalysisId, setActiveAnalysisId] = useState<string | null>(null);

  useEffect(() => {
    try {
      const stored = localStorage.getItem("sra_history");
      if (stored) setHistory(JSON.parse(stored));
    } catch {
      // ignore
    }
  }, []);

  const saveToHistory = (analysis: SavedAnalysis) => {
    setHistory(prev => {
      const updated = [analysis, ...prev].slice(0, 50); // keep last 50
      localStorage.setItem("sra_history", JSON.stringify(updated));
      return updated;
    });
  };

  const selectedModel = useMemo(() => models.find(entry => entry.name === model) ?? null, [models, model]);
  const analysisPhase = useMemo(() => ANALYSIS_PHASES[Math.min(Math.floor(elapsedSeconds / 3), ANALYSIS_PHASES.length - 1)], [elapsedSeconds]);

  const activeAnalysis = useMemo(() => history.find(h => h.id === activeAnalysisId) || null, [history, activeAnalysisId]);

  useEffect(() => { appWindow.isMaximized().then(setIsMaximized).catch(() => { }); }, [appWindow]);

  useEffect(() => {
    if (!isRunning || runStartedAt === null) {
      setElapsedSeconds(0);
      return;
    }
    const tick = () => setElapsedSeconds(Math.max(0, Math.floor((Date.now() - runStartedAt) / 1000)));
    tick();
    const timer = window.setInterval(tick, 1000);
    return () => window.clearInterval(timer);
  }, [isRunning, runStartedAt]);

  useEffect(() => {
    let cancelled = false;
    async function loadModels() {
      setIsModelsLoading(true);
      try {
        const payload = await invoke<OllamaModelsPayload>("list_ollama_models");
        if (cancelled) return;
        setModels(payload.models);
        setIsLocalOllamaAvailable(payload.localAvailable);
        setModel(current => {
          if (payload.models.some(entry => entry.name === current)) return current;
          return payload.models.find(entry => entry.installed)?.name ?? payload.models[0]?.name ?? current;
        });
      } catch (e) {
        if (!cancelled) {
          setModelsError(e instanceof Error ? e.message : String(e));
          setModels([]);
          setIsLocalOllamaAvailable(false);
        }
      } finally {
        if (!cancelled) setIsModelsLoading(false);
      }
    }
    loadModels();
    return () => { cancelled = true; };
  }, []);

  const canRunAnalysis = !isRunning && (noAi || !!selectedModel?.installed);

  async function runAnalysis() {
    if (!canRunAnalysis) return;
    setIsRunning(true);
    setError(null);
    setRunStartedAt(Date.now());
    try {
      const r = await invoke<AnalysisResponse>("run_project_analysis", {
        request: { projectPath, model, language, noAi } satisfies AnalysisRequest,
      });

      const reportMarkdown = extractReport(r.transcript);
      const ov = extractOverview(r.transcript);

      const newAnalysis: SavedAnalysis = {
        id: Date.now().toString(),
        projectPath,
        model: noAi ? "Deterministic" : model,
        date: Date.now(),
        reportMarkdown: reportMarkdown,
        score: ov.score,
        riskTier: ov.riskTier
      };

      saveToHistory(newAnalysis);
      setActiveAnalysisId(newAnalysis.id);

    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setIsRunning(false);
      setRunStartedAt(null);
    }
  }

  async function refreshModels() {
    setIsModelsLoading(true);
    try {
      const payload = await invoke<OllamaModelsPayload>("list_ollama_models");
      setModels(payload.models);
      setIsLocalOllamaAvailable(payload.localAvailable);
    } catch (e) {
      setModelsError(e instanceof Error ? e.message : String(e));
    } finally {
      setIsModelsLoading(false);
    }
  }

  async function downloadModel(name: string) {
    setDownloadingModel(name);
    try {
      await invoke<string>("pull_ollama_model", { model: name });
      setModel(name);
      await refreshModels();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setDownloadingModel(null);
    }
  }

  return (
    <div className="shell">
      <div className="window-frame">
        <header className="titlebar" data-tauri-drag-region>
          <div className="tb-left" data-tauri-drag-region>
            <div className="app-icon" style={{ background: 'transparent', color: 'var(--accent)' }}>
              <ShieldAlert size={16} />
            </div>
            <span className="app-title">Security Resilience Analyzer</span>
          </div>
          <div className="tb-right" data-tauri-drag-region>
            <div className="status-badge">
              <span className={`s-dot ${isRunning ? "running" : "ready"}`} />
              {isRunning ? (language === 'tr' ? "Çalışıyor" : "Running") : (language === 'tr' ? "Hazır" : "Ready")}
            </div>
            <div className="wc">
              <button className="wc-btn" onClick={() => appWindow.minimize()} aria-label="Minimize"><Minus size={15} /></button>
              <button className="wc-btn" onClick={async () => { await appWindow.toggleMaximize(); setIsMaximized(await appWindow.isMaximized()); }} aria-label="Maximize">
                <Square size={13} />
              </button>
              <button className="wc-btn wc-close" onClick={() => appWindow.close()} aria-label="Close"><X size={15} /></button>
            </div>
          </div>
        </header>

        <div className="layout">
          <aside className="sidebar">
            <div className="sb-section">
              <p className="sb-title">{language === 'tr' ? 'YAPILANDIRMA' : 'Configuration'}</p>

              <div className="field">
                <span style={{ display: 'flex', alignItems: 'center', gap: '6px' }}><FolderOpen size={14} /> {language === 'tr' ? 'Proje Dizini' : 'Project path'}</span>
                <input type="text" value={projectPath} onChange={e => setProjectPath(e.target.value)} />
              </div>

              <div className="field model-field">
                <span style={{ display: 'flex', alignItems: 'center', gap: '6px' }}><Cpu size={14} /> Model</span>
                <div className="model-trigger-wrap">
                  <div className="model-trigger" style={{ padding: 0, display: 'flex', flex: 1 }}>
                    <input
                      type="text"
                      value={model}
                      onChange={e => setModel(e.target.value)}
                      placeholder={language === 'tr' ? "Model yazın veya seçin..." : "Type or select model..."}
                      style={{ border: 'none', background: 'transparent', flex: 1, height: '100%', padding: '7px 10px', fontSize: '12.5px', color: 'var(--text)', outline: 'none' }}
                    />
                    <button
                      onClick={() => { setIsModelOpen(v => !v); if (!isModelOpen && !models.length) refreshModels(); }}
                      style={{ background: 'transparent', border: 'none', borderLeft: '1px solid var(--b)', padding: '0 8px', color: 'var(--t2)', display: 'grid', placeItems: 'center', cursor: 'pointer' }}
                    >
                      <ChevronDown size={14} className={isModelOpen ? "model-caret open" : "model-caret"} />
                    </button>
                  </div>
                  <button className="model-refresh-btn" onClick={refreshModels} disabled={isModelsLoading || !!downloadingModel} title="Refresh model list">
                    <RefreshCw size={14} className={isModelsLoading ? "spin" : ""} />
                  </button>
                  {(!selectedModel?.installed && model.trim() !== "" && !noAi) && (
                    <button className="model-dl-btn" style={{ marginLeft: '4px' }} onClick={() => downloadModel(model)} disabled={!!downloadingModel || !isLocalOllamaAvailable} title={`Download ${model}`}>
                      {downloadingModel === model ? <RefreshCw size={14} className="spin" /> : <Download size={14} />}
                    </button>
                  )}
                </div>

                {isModelOpen && (
                  <div className="model-dropdown">
                    {isModelsLoading && <div className="model-empty">{language === 'tr' ? 'Modeller Yükleniyor...' : 'Loading models...'}</div>}
                    {!isModelsLoading && models.slice(0, 100).map(entry => {
                      const isSelected = entry.name === model;
                      const isDownloading = downloadingModel === entry.name;
                      return (
                        <div key={entry.name} className={isSelected ? "model-option selected" : "model-option"}>
                          <button className="model-option-btn" onClick={() => { setModel(entry.name); setIsModelOpen(false); }}>
                            <span className="model-option-name">{entry.name}</span>
                            <span className="model-option-meta">{formatBytes(entry.size)}</span>
                          </button>
                          {!entry.installed && (
                            <button className="model-dl-btn" onClick={() => downloadModel(entry.name)} disabled={!!downloadingModel || !isLocalOllamaAvailable} title="Download">
                              {isDownloading ? <RefreshCw size={13} className="spin" /> : <Download size={13} />}
                            </button>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              <div className="field">
                <span style={{ display: 'flex', alignItems: 'center', gap: '6px' }}><Globe size={14} /> Language</span>
                <select value={language} onChange={e => setLanguage(e.target.value)}>
                  <option value="tr">Türkçe (Turkish)</option>
                  <option value="en">English (İngilizce)</option>
                </select>
              </div>

              <label className="toggle-row">
                <input type="checkbox" checked={noAi} onChange={() => setNoAi(v => !v)} />
                <span>{language === 'tr' ? 'Yapay Zeka Yorumlamasını Kapat (Sadece Kurallı Motor)' : 'Disable AI interpretation'}</span>
              </label>

              <button className="run-btn" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '8px' }} onClick={runAnalysis} disabled={!canRunAnalysis && !noAi}>
                {isRunning ? <RefreshCw size={15} className="spin" /> : <Play size={15} fill="currentColor" />}
                {isRunning ? (language === 'tr' ? "ÇALIŞIYOR..." : "RUNNING...") : (language === 'tr' ? "ANALİZİ BAŞLAT" : "START ANALYSIS")}
              </button>

              {isRunning && (
                <div className="run-progress-card">
                  <div className="run-progress-top">
                    <span>{language === 'tr' ? 'Analiz devam ediyor' : 'Analysis in progress'}</span>
                    <strong>{elapsedSeconds}s</strong>
                  </div>
                  <div className="run-progress-bar" aria-hidden="true">
                    <div className="run-progress-bar-fill" />
                  </div>
                  <div className="run-progress-bottom">
                    <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: '120px' }} title={analysisPhase}>{analysisPhase}</span>
                    <span>{noAi ? (language === 'tr' ? 'Deterministik Mod' : 'Deterministic mode') : `Model: ${model}`}</span>
                  </div>
                </div>
              )}

              {error && <p className="err-box">{error}</p>}
            </div>

            <div className="sb-section sb-metrics" style={{ overflowY: "auto" }}>
              <p className="sb-title" style={{ display: 'flex', alignItems: 'center', gap: '6px' }}><History size={14} /> {language === 'tr' ? 'ANALİZ GEÇMİŞİ' : 'Analysis History'}</p>
              <div className="history-list">
                {history.length === 0 && <span className="history-empty">{language === 'tr' ? 'Geçmiş analiz bulunamadı.' : 'No past analysis.'}</span>}
                {history.map(item => (
                  <button
                    key={item.id}
                    className={`history-item ${activeAnalysisId === item.id ? 'active' : ''}`}
                    onClick={() => setActiveAnalysisId(item.id)}
                  >
                    <div className="hi-top">
                      <span className="hi-path" title={item.projectPath}>{item.projectPath.split(/[\\/]/).pop()}</span>
                      <span className="hi-date">{new Date(item.date).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</span>
                    </div>
                    <div className="hi-bottom">
                      <span className="hi-model">{item.model}</span>
                      <span className="hi-score">{item.score !== "-" ? `Score: ${item.score.substring(0, 4)}` : ""}</span>
                    </div>
                  </button>
                ))}
              </div>
            </div>
          </aside>

          <main className="main" style={{ display: "flex", flexDirection: "column", minHeight: 0 }}>
            <div className="tab-bar">
              <span className="active-path-label" style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <FolderOpen size={15} color="var(--accent)" />
                {activeAnalysis ? activeAnalysis.projectPath : (isRunning ? projectPath : (language === 'tr' ? "SRA Paneli" : "SRA Dashboard"))}
              </span>
              {activeAnalysis && (
                <span className="active-meta-label" style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <History size={13} /> {new Date(activeAnalysis.date).toLocaleString()} • <Cpu size={13} /> {activeAnalysis.model === 'Deterministic' && language === 'tr' ? 'Kurallı Tarama (AI Yok)' : activeAnalysis.model}
                </span>
              )}
            </div>

            <div className="report-viewport">
              {isRunning ? (
                <div className="live-loader">
                  <div className="spinner"></div>
                  <h2>{language === 'tr' ? 'Analiz Ediliyor: ' : 'Analyzing: '} {projectPath.split(/[\\/]/).pop()}...</h2>
                  <p>{analysisPhase}</p>
                </div>
              ) : activeAnalysis ? (
                <div className="markdown-body">
                  <ReactMarkdown
                    remarkPlugins={[remarkGfm]}
                    components={{
                      code(props) {
                        const { children, className, node, ...rest } = props
                        const match = /language-(\w+)/.exec(className || '')
                        if (match && match[1] === 'mermaid') {
                          return <MermaidGraph chart={String(children).replace(/\n$/, '')} />
                        }
                        return <code {...rest} className={className}>{children}</code>
                      }
                    }}
                  >
                    {activeAnalysis.reportMarkdown}
                  </ReactMarkdown>
                </div>
              ) : (
                <EmptyState isTr={language === 'tr'} />
              )}
            </div>
          </main>
        </div>
      </div>
    </div>
  );
}

function EmptyState({ isTr }: { isTr: boolean }) {
  return (
    <div className="empty-state">
      <div className="empty-icon"><ShieldAlert size={28} /></div>
      <h3>{isTr ? 'Görüntülenecek Analiz Yok' : 'No analysis selected'}</h3>
      <p>{isTr ? 'Sol menüden yeni bir analiz başlatın veya detayları görmek için geçmiş bir ris raporuna tıklayın.' : 'Start a new analysis from the sidebar or select a past report to view the results here.'}</p>
    </div>
  );
}
