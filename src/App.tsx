import { useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import {
  Activity,
  Bot,
  BrainCircuit,
  CheckCircle2,
  ChevronDown,
  CircleStop,
  Code2,
  Database,
  FileDiff,
  FolderKanban,
  Gauge,
  GitBranch,
  LayoutDashboard,
  ListChecks,
  Play,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Wrench,
  XCircle,
} from "lucide-react";
import "./styles.css";
import { EgressPreviewDialog, type EgressPreview } from "./components/EgressPreviewDialog";
import { BudgetSettingsDialog } from "./components/BudgetSettingsDialog";
import { ClassificationDialog } from "./components/ClassificationDialog";
import { AuditPanel } from "./components/AuditPanel";
import { GovernancePanel } from "./components/GovernancePanel";
import { VsNfdPanel } from "./components/VsNfdPanel";
import { LicensePanel } from "./components/LicensePanel";
import { AegisCore } from "./components/AegisCore";
import { AuthGate, type Session } from "./components/AuthGate";
import { SecurityPanel } from "./components/SecurityPanel";
import { editionHasPro, editionHasDefense } from "./core/edition";
import { KnowledgePanel } from "./components/KnowledgePanel";
import { ApprovalsPanel } from "./components/ApprovalsPanel";
import { useT, LanguageSelect } from "./i18n";

type Message = { role: "user" | "assistant"; content: string };
type DevStatus = {
  git_available: boolean;
  node_available: boolean;
  rust_available: boolean;
  ollama_available: boolean;
  version: string;
};
type ProviderStatus = {
  id: string;
  name: string;
  configured: boolean;
  local: boolean;
};
type ChatResult = {
  provider: string;
  model: string;
  content: string;
  input_tokens?: number;
  output_tokens?: number;
};
type ProviderId = "auto" | "ollama" | "openai" | "anthropic";
type Project = {
  id: string;
  name: string;
  workspace_path: string;
  created_at: string;
};
type WorkspaceStatus = {
  project_id: string;
  path: string;
  is_git_repository: boolean;
  branch?: string;
  changed_files: string[];
};
type DeveloperActionResult = {
  action: string;
  success: boolean;
  output: string;
};
type DeveloperActionPlan = {
  token: string;
  action: string;
  command: string;
  workspace: string;
  risk: string;
  expires_at: number;
};
type AgentAvailability = {
  available: boolean;
  state?: string;
  adapter?: string;
  message?: string;
  version?: string;
};
type AgentActivity = {
  id?: string;
  at?: string;
  kind?: string;
  title?: string;
  message?: string;
  status?: string;
};
type AgentRun = {
  id: string;
  task?: string;
  status: string;
  created_at?: string;
  updated_at?: string;
  summary?: string;
  message?: string;
  result?: string;
  error?: string;
  activities?: AgentActivity[];
  changed_files?: string[];
  files?: string[];
  diff?: string;
  test_output?: string;
  promoted?: boolean;
};
type AgentPlan = {
  id?: string;
  run_id?: string;
  token?: string;
  task?: string;
  summary?: string;
  risk?: string;
  approval_required?: boolean;
  steps?: Array<string | { title?: string; description?: string }>;
  files?: string[];
  diff?: string;
  expires_at?: number;
};
type PromotionPlan = {
  run_id: string;
  token: string;
  summary?: string;
  risk?: string;
  files?: string[];
  diff?: string;
  expires_at?: number;
  base_head?: string;
  candidate_head?: string;
  target_branch?: string;
};

const navGroups = [
  {
    label: "ARBEITEN",
    items: [
      ["AI Chat", BrainCircuit],
      ["Projekte", FolderKanban],
      ["Freigaben", ListChecks],
    ],
  },
  {
    label: "ENTWICKLUNG",
    items: [
      ["Developer Agent", Bot],
      ["Code & Tools", Code2],
    ],
  },
  {
    label: "SYSTEM",
    items: [
      ["Sicherheit", ShieldCheck],
      ["Wissen & Pfade", Database],
      ["API & Einstellungen", Settings],
    ],
  },
] as const;

export default function App() {
  const t = useT();
  const [page, setPage] = useState("Startseite");
  const [provider, setProvider] = useState<ProviderId>("auto");
  const [privacyLocal, setPrivacyLocal] = useState(false);
  const [egressPreview, setEgressPreview] = useState<EgressPreview | null>(null);
  const [pendingMessages, setPendingMessages] = useState<Message[] | null>(null);
  const [showBudget, setShowBudget] = useState(false);
  const [showMarkings, setShowMarkings] = useState(false);
  const [airGap, setAirGap] = useState(false);
  const [session, setSession] = useState<Session | null>(null);
  const navLabel = (name: string) =>
    name === "Projekte" ? t("nav.projects")
    : name === "API & Einstellungen" ? t("nav.settings")
    : name === "Freigaben" ? t("nav.approvals")
    : name;
  const groupLabel = (label: string) =>
    label === "ARBEITEN" ? t("nav.group.work")
    : label === "ENTWICKLUNG" ? t("nav.group.dev")
    : label === "SYSTEM" ? t("nav.group.system")
    : label;
  const [model, setModel] = useState("");
  const [models, setModels] = useState<string[]>([]);
  const [messages, setMessages] = useState<Message[]>([]);
  const [prompt, setPrompt] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [providers, setProviders] = useState<ProviderStatus[]>([]);
  const [status, setStatus] = useState<DevStatus | null>(null);
  const [keys, setKeys] = useState<Record<string, string>>({
    openai: "",
    anthropic: "",
  });
  const [projects, setProjects] = useState<Project[]>([]);
  const [projectName, setProjectName] = useState("");
  const [workspacePath, setWorkspacePath] = useState("");
  const [selectedProject, setSelectedProjectValue] = useState("");
  const [workspace, setWorkspace] = useState<WorkspaceStatus | null>(null);
  const [devAction, setDevAction] = useState<DeveloperActionResult | null>(
    null,
  );
  const [devPlan, setDevPlan] = useState<DeveloperActionPlan | null>(null);
  const [devBusy, setDevBusy] = useState("");
  const [agentStatus, setAgentStatus] = useState<AgentAvailability | null>(
    null,
  );
  const [agentRuns, setAgentRuns] = useState<AgentRun[]>([]);
  const [agentPlan, setAgentPlan] = useState<AgentPlan | null>(null);
  const [promotionPlan, setPromotionPlan] = useState<PromotionPlan | null>(null);
  const [agentTask, setAgentTask] = useState("");
  const [agentBusy, setAgentBusy] = useState("");
  const [agentError, setAgentError] = useState("");
  const [agentRefreshError, setAgentRefreshError] = useState("");
  const agentContext = useRef({ projectId: "", generation: 0 });
  const agentRefresh = useRef<Promise<void> | null>(null);
  const agentOperation = useRef<{ kind: string; token: symbol } | null>(null);
  const agentRevision = useRef(0);

  function setSelectedProject(id: string) {
    if (agentContext.current.projectId !== id) {
      agentContext.current = { projectId: id, generation: agentContext.current.generation + 1 };
      agentOperation.current = null;
      agentRevision.current++;
      setAgentPlan(null);
      setPromotionPlan(null);
      setAgentRuns([]);
      setAgentStatus(null);
      setAgentError("");
      setAgentRefreshError("");
      setAgentBusy("");
      setAgentTask("");
    }
    setSelectedProjectValue(id);
  }
  const selectedProvider = useMemo(
    () => providers.find((p) => p.id === provider),
    [provider, providers],
  );

  async function refresh() {
    setError("");
    const [dev, configured, savedProjects] = await Promise.all([
      invoke<DevStatus>("developer_status"),
      invoke<ProviderStatus[]>("provider_status"),
      invoke<Project[]>("list_projects"),
    ]);
    setStatus(dev);
    setProviders(configured);
    setProjects(savedProjects);
    try {
      const local = await invoke<string[]>("ollama_models");
      setModels(local);
      if (provider === "ollama" && !model && local[0]) setModel(local[0]);
    } catch {
      setModels([]);
    }
    try {
      const ag = await invoke<{ enabled: boolean }>("air_gap_get");
      setAirGap(ag.enabled);
    } catch {
      /* Air-Gap-Status optional; Startseite funktioniert auch ohne. */
    }
  }
  useEffect(() => {
    refresh().catch((e) => setError(String(e)));
  }, []);

  function chooseProvider(next: ProviderId) {
    setProvider(next);
    setError("");
    if (next === "ollama") setModel(models[0] || "");
    else if (next === "openai") setModel("gpt-5.4");
    else if (next === "anthropic") setModel("claude-sonnet-4-5-20250929");
    else setModel("");
  }

  // Schritt 1: Vorschau beim Gate anfordern. Harte Sperren (Kennzeichnung, nur-lokal,
  // Limit) werfen hier und werden als Fehler gezeigt; sonst öffnet sich der Freigabe-Dialog.
  async function send() {
    const text = prompt.trim();
    if (!text || busy) return;
    const next: Message[] = [...messages, { role: "user", content: text }];
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const preview = await invoke<EgressPreview>("egress_preview", {
        request: {
          provider,
          model: model || null,
          messages: next,
          only_local: privacyLocal,
        },
      });
      setPendingMessages(next);
      setEgressPreview(preview);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  // Schritt 2: nach ausdrücklicher Freigabe den Einmal-Token einlösen und senden.
  async function confirmEgress(costOk: boolean) {
    const preview = egressPreview;
    const next = pendingMessages;
    if (!preview || !next) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const result = await invoke<ChatResult>("egress_send", {
        request: {
          provider,
          model: model || null,
          messages: next,
          only_local: privacyLocal,
          cost_ok: costOk,
        },
        token: preview.token,
      });
      setMessages(next.concat({ role: "assistant", content: result.content }));
      setPrompt("");
      setNotice(
        `${result.provider} · ${result.model}${result.input_tokens != null ? ` · ${result.input_tokens} rein / ${result.output_tokens ?? 0} raus` : ""}`,
      );
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
      setEgressPreview(null);
      setPendingMessages(null);
    }
  }
  function cancelEgress() {
    setEgressPreview(null);
    setPendingMessages(null);
  }

  async function saveKey(id: string) {
    setError("");
    setNotice("");
    try {
      await invoke("save_provider_key", { provider: id, apiKey: keys[id] });
      setKeys((v) => ({ ...v, [id]: "" }));
      await refresh();
      setNotice(
        "API-Schlüssel wurde im geschützten Betriebssystem-Speicher hinterlegt.",
      );
    } catch (e) {
      setError(String(e));
    }
  }
  async function removeKey(id: string) {
    try {
      await invoke("delete_provider_key", { provider: id });
      await refresh();
      setNotice("Gespeicherter Schlüssel wurde entfernt.");
    } catch (e) {
      setError(String(e));
    }
  }

  async function chooseWorkspace() {
    const path = await invoke<string | null>("pick_workspace");
    if (path) setWorkspacePath(path);
  }
  async function createProject() {
    setError("");
    setNotice("");
    if (!projectName.trim() || !workspacePath) {
      setError("Bitte Projektname und Workspace-Ordner angeben.");
      return;
    }
    try {
      const project = await invoke<Project>("save_project", {
        project: {
          id: crypto.randomUUID(),
          name: projectName.trim(),
          workspace_path: workspacePath,
          created_at: new Date().toISOString(),
        },
      });
      setProjectName("");
      setWorkspacePath("");
      setSelectedProject(project.id);
      await refresh();
      setWorkspace(
        await invoke<WorkspaceStatus>("workspace_status", {
          projectId: project.id,
        }),
      );
      setNotice("Projekt und Workspace wurden sicher zugeordnet.");
    } catch (e) {
      setError(String(e));
    }
  }
  async function inspectProject(id: string) {
    setSelectedProject(id);
    setError("");
    setNotice("");
    if (!id) {
      setWorkspace(null);
      return;
    }
    const context = agentContext.current;
    setWorkspace(null);
    try {
      const nextWorkspace = await invoke<WorkspaceStatus>("workspace_status", { projectId: id });
      if (agentContext.current === context) setWorkspace(nextWorkspace);
    } catch (e) {
      if (agentContext.current === context) {
        setWorkspace(null);
        setError(String(e));
      }
    }
  }
  async function removeProject(id: string) {
    try {
      await invoke("delete_project", { projectId: id });
      if (selectedProject === id) {
        setSelectedProject("");
        setWorkspace(null);
      }
      await refresh();
    } catch (e) {
      setError(String(e));
    }
  }
  async function planDeveloperAction(action: string) {
    if (!selectedProject || devBusy) return;
    setDevBusy(`plan:${action}`);
    setError("");
    setDevAction(null);
    setDevPlan(null);
    try {
      setDevPlan(
        await invoke<DeveloperActionPlan>("plan_developer_action", {
          projectId: selectedProject,
          action,
        }),
      );
    } catch (e) {
      setError(String(e));
    } finally {
      setDevBusy("");
    }
  }
  async function executeDeveloperAction() {
    if (!devPlan || devBusy) return;
    const plan = devPlan;
    setDevBusy(`execute:${plan.action}`);
    setError("");
    setDevAction(null);
    try {
      setDevAction(
        await invoke<DeveloperActionResult>("execute_developer_action", {
          token: plan.token,
        }),
      );
      setDevPlan(null);
      if (plan.action === "git_status") await inspectProject(selectedProject);
    } catch (e) {
      setError(String(e));
    } finally {
      setDevBusy("");
    }
  }
  function cancelDeveloperAction() {
    if (devBusy) return;
    setDevPlan(null);
    setNotice("Developer-Aktion wurde abgebrochen.");
  }

  async function refreshAgent() {
    // One native refresh at a time, including manual and post-action refreshes.
    // agent_runs can initiate backend verification, so overlapping polls matter.
    if (agentRefresh.current) return agentRefresh.current;
    const context = agentContext.current;
    if (!context.projectId) return;
    const revision = agentRevision.current;
    const request = (async () => {
      const [statusResult, runsResult] = await Promise.allSettled([
        invoke<AgentAvailability>("agent_status", { projectId: context.projectId }),
        invoke<AgentRun[]>("agent_runs", { projectId: context.projectId }),
      ]);
      if (agentContext.current !== context || agentRevision.current !== revision) return;
      if (statusResult.status === "fulfilled") setAgentStatus(statusResult.value);
      if (runsResult.status === "fulfilled") {
        setAgentRuns(Array.isArray(runsResult.value) ? runsResult.value : []);
      }
      const failure = [statusResult, runsResult].find(result => result.status === "rejected");
      setAgentRefreshError(failure?.status === "rejected" ? String(failure.reason) : "");
      // Polls never clear or replace the explicit plan/promotion approval cards.
    })();
    agentRefresh.current = request;
    try { await request; }
    finally { if (agentRefresh.current === request) agentRefresh.current = null; }
  }

  async function agentAction(kind: string, action: (current: () => boolean) => Promise<void>) {
    const existing = agentOperation.current;
    // A startup can be cancelled while its approval command is still running.
    if (existing && !(kind === "cancelling" && existing.kind === "approving")) return;
    const context = agentContext.current;
    if (!context.projectId) return;
    const operation = { kind, token: Symbol(kind) };
    agentOperation.current = operation;
    agentRevision.current++;
    const current = () => agentContext.current === context && agentOperation.current === operation;
    setAgentBusy(kind);
    setAgentError("");
    try { await action(current); }
    catch (error) { if (current()) setAgentError(String(error)); }
    finally {
      if (current()) {
        agentRevision.current++;
        agentOperation.current = null;
        setAgentBusy("");
        // Finish any older refresh before requesting the action's current state.
        if (agentRefresh.current) await agentRefresh.current;
        if (agentContext.current === context) await refreshAgent();
      }
    }
  }

  async function createAgentPlan() {
    const task = agentTask.trim();
    if (!task || !selectedProject) return;
    const projectId = selectedProject;
    await agentAction("planning", async current => {
      setAgentPlan(null);
      const plan = await invoke<AgentPlan>("create_agent_plan", { projectId, task });
      if (current()) setAgentPlan(plan);
    });
  }
  async function approveAgentPlan() {
    if (!agentPlan) return;
    const projectId = selectedProject;
    const plan = agentPlan;
    await agentAction("approving", async current => {
      await invoke("approve_agent_plan", {
        projectId, runId: plan.run_id || plan.id, token: plan.token,
      });
      if (current()) { setAgentPlan(null); setAgentTask(""); }
    });
  }
  async function cancelAgent(runId?: string) {
    const projectId = selectedProject;
    const target = runId || agentPlan?.run_id || agentPlan?.id;
    if (!target) return;
    await agentAction("cancelling", async current => {
      setAgentRuns(runs => runs.map(run => run.id === target ? { ...run, status: "cancelling" } : run));
      await invoke("cancel_agent_run", { projectId, runId: target });
      if (current()) {
        setAgentPlan(plan => (plan?.run_id || plan?.id) === target ? null : plan);
        setPromotionPlan(plan => plan?.run_id === target ? null : plan);
      }
    });
  }
  async function prepareAgentPromotion(runId: string) {
    const projectId = selectedProject;
    await agentAction("preparing-promotion", async current => {
      const plan = await invoke<PromotionPlan>("prepare_agent_promotion", { projectId, runId });
      if (current()) setPromotionPlan(plan);
    });
  }
  async function approveAgentPromotion() {
    if (!promotionPlan) return;
    const projectId = selectedProject;
    const plan = promotionPlan;
    await agentAction("promoting", async current => {
      await invoke("approve_agent_promotion", { projectId, runId: plan.run_id, token: plan.token });
      if (current()) setPromotionPlan(null);
    });
  }

  useEffect(() => {
    if (page !== "Developer Agent" || !selectedProject) return;
    let stopped = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    async function poll() {
      await refreshAgent();
      if (!stopped) timer = setTimeout(poll, 2_000);
    }
    void poll();
    return () => { stopped = true; if (timer) clearTimeout(timer); };
  }, [page, selectedProject]);

  const chat = (
    <section className="workspace">
      <p className="eyebrow">{t("chat.eyebrow")}</p>
      <h1>AI Chat</h1>
      <div className="statusbar">
        <select
          value={provider}
          onChange={(e) => chooseProvider(e.target.value as ProviderId)}
        >
          <option value="auto">AUTO</option>
          <option value="ollama">Local AI · Ollama</option>
          <option value="openai">OpenAI</option>
          <option value="anthropic">Anthropic · Claude</option>
        </select>
        {provider === "ollama" ? (
          <select value={model} onChange={(e) => setModel(e.target.value)}>
            <option value="">{t("chat.model.local")}</option>
            {models.map((m) => (
              <option key={m}>{m}</option>
            ))}
          </select>
        ) : provider !== "auto" ? (
          <input
            value={model}
            onChange={(e) => setModel(e.target.value)}
            aria-label="Modell"
          />
        ) : (
          <span>{t("chat.auto.hint")}</span>
        )}
        <div className="privacy-toggle" role="group" aria-label={t("privacy.mode.label")}>
          <button
            className={!privacyLocal ? "on" : ""}
            onClick={() => setPrivacyLocal(false)}
          >
            {t("privacy.mode.cloud")}
          </button>
          <button
            className={privacyLocal ? "on" : ""}
            onClick={() => setPrivacyLocal(true)}
          >
            {t("privacy.mode.local")}
          </button>
        </div>
        <button onClick={() => refresh()}>{t("chat.checkstatus")}</button>
      </div>
      {privacyLocal ? (
        <div className="notice">{t("privacy.mode.localnote")}</div>
      ) : (
        selectedProvider?.local === false && (
          <div className="cloud-warning">
            {t("chat.cloudwarning", { name: selectedProvider.name })}
          </div>
        )
      )}
      <div className="chatlog">
        {messages.length === 0 ? (
          <div className="empty">
            <BrainCircuit />
            <strong>{t("chat.empty.title")}</strong>
            <span>{t("chat.empty.sub")}</span>
          </div>
        ) : (
          messages.map((m, i) => (
            <div className={`bubble ${m.role}`} key={i}>
              <strong>{m.role === "user" ? t("chat.you") : "Workshop"}</strong>
              <div>{m.content}</div>
            </div>
          ))
        )}
      </div>
      {error && <div className="error">{error}</div>}
      {notice && <div className="notice">{notice}</div>}
      <div className="composer">
        <textarea
          value={prompt}
          onChange={(e) => setPrompt(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault();
              send();
            }
          }}
          placeholder={t("chat.placeholder")}
        />
        <button disabled={busy} onClick={send}>
          {busy ? t("chat.working") : t("chat.send")}
        </button>
      </div>
    </section>
  );

  if (!session) return <AuthGate onAuthenticated={setSession} />;

  return (
    <div className="shell">
      <aside>
        <div className="brand">
          <div className="mark"><i></i><i></i><i></i></div>
          <div>
            <strong>AEGIS</strong>
            <span>Souveräner KI-Arbeitsplatz</span>
          </div>
        </div>
        <nav>
          <button
            className={page === "Startseite" ? "active" : ""}
            onClick={() => setPage("Startseite")}
          >
            <LayoutDashboard />
            {t("nav.overview")}
          </button>
          {navGroups.map((group) => (
            <details className="nav-group" open key={group.label}>
              <summary>
                <span>{groupLabel(group.label)}</span>
                <ChevronDown />
              </summary>
              {group.items.map(([name, Icon]) => (
                <button
                  key={name}
                  className={page === name ? "active" : ""}
                  onClick={() => setPage(name)}
                >
                  <Icon />
                  {navLabel(name)}
                </button>
              ))}
            </details>
          ))}
        </nav>
        <div className="sidebar-state">
          <span className="state-dot" />
          <div>
            <strong>{t("sidebar.ready")}</strong>
            <small>
              {status?.ollama_available
                ? t("sidebar.local.connected")
                : t("sidebar.local.disconnected")}
            </small>
          </div>
        </div>
        <div className="privacy">
          <ShieldCheck />
          <div>
            <strong>{t("privacy.localfirst")}</strong>
            <span>{t("privacy.cloudmark")}</span>
          </div>
        </div>
        <div className="user-row">
          <div>
            <strong>{session.username}</strong>
            <small>Rolle: {session.role}</small>
          </div>
          <button
            onClick={async () => {
              try {
                await invoke("auth_logout", { token: session.token });
              } catch {
                /* Sitzung clientseitig in jedem Fall beenden */
              }
              setSession(null);
            }}
          >
            Abmelden
          </button>
        </div>
        <div className="lang-row">
          <span>{t("lang.label")}</span>
          <LanguageSelect />
        </div>
      </aside>
      <main>
        {page === "Startseite" ? (
          <>
            <header className="home-hero">
              <div className="hero-text">
                <p className="eyebrow">
                  {t("home.eyebrow.edition")} · {status?.version ?? "0.2.0-dev.1"}
                </p>
                <h1>{t("home.greeting")}</h1>
                <p>{t("home.subtitle")}</p>
                <span className="badge">{t("home.badge")}</span>
              </div>
              <div className="hero-core">
                <AegisCore
                  localReady={!!status?.ollama_available}
                  airGap={airGap}
                />
              </div>
            </header>
            <div className="overview-grid">
              <section className="focus-card">
                <div className="focus-icon">
                  <Bot />
                </div>
                <div>
                  <span className="section-kicker">{t("home.focus.kicker")}</span>
                  <h2>{t("home.focus.title")}</h2>
                  <p>{t("home.focus.body")}</p>
                  <div className="focus-actions">
                    <button onClick={() => setPage("AI Chat")}>
                      {t("home.focus.start")}
                    </button>
                    <button
                      className="secondary"
                      onClick={() => setPage("Projekte")}
                    >
                      {t("home.focus.pick")}
                    </button>
                  </div>
                </div>
              </section>
              <section className="health-card">
                <div className="section-title">
                  <div>
                    <span className="section-kicker">{t("home.health.kicker")}</span>
                    <h2>{t("home.health.title")}</h2>
                  </div>
                  <Activity />
                </div>
                <div className="health-list">
                  <div>
                    <span
                      className={`health-icon ${status?.ollama_available ? "ready" : "waiting"}`}
                    >
                      <BrainCircuit />
                    </span>
                    <p>
                      <strong>{t("home.health.localai")}</strong>
                      <small>
                        {status?.ollama_available
                          ? t("home.health.ollama.on")
                          : t("home.health.ollama.off")}
                      </small>
                    </p>
                    <b>{status?.ollama_available ? t("home.health.ready") : t("home.health.check")}</b>
                  </div>
                  <div>
                    <span
                      className={`health-icon ${status?.git_available ? "ready" : "waiting"}`}
                    >
                      <GitBranch />
                    </span>
                    <p>
                      <strong>{t("home.health.git")}</strong>
                      <small>
                        {selectedProject
                          ? t("home.health.project.on")
                          : t("home.health.project.off")}
                      </small>
                    </p>
                    <b>{selectedProject ? t("home.health.active") : t("home.health.open")}</b>
                  </div>
                  <div>
                    <span className="health-icon ready">
                      <ShieldCheck />
                    </span>
                    <p>
                      <strong>{t("home.health.broker")}</strong>
                      <small>{t("home.health.broker.sub")}</small>
                    </p>
                    <b>{t("home.health.active")}</b>
                  </div>
                </div>
              </section>
            </div>
            <section className="dashboard-section">
              <div className="section-title">
                <div>
                  <span className="section-kicker">{t("home.quick.kicker")}</span>
                  <h2>{t("home.quick.title")}</h2>
                </div>
                <span className="section-note">
                  {t("home.quick.count", { n: projects.length })}
                </span>
              </div>
              <div className="quick-grid">
                <button onClick={() => setPage("AI Chat")}>
                  <span className="quick-icon blue">
                    <BrainCircuit />
                  </span>
                  <div>
                    <strong>AI Chat</strong>
                    <small>{t("home.quick.chat.sub")}</small>
                  </div>
                  <span>{t("home.open")}</span>
                </button>
                <button onClick={() => setPage("Projekte")}>
                  <span className="quick-icon violet">
                    <FolderKanban />
                  </span>
                  <div>
                    <strong>{t("nav.projects")}</strong>
                    <small>{t("home.quick.projects.sub")}</small>
                  </div>
                  <span>{projects.length || t("home.new")}</span>
                </button>
                <button onClick={() => setPage("Code & Tools")}>
                  <span className="quick-icon green">
                    <Wrench />
                  </span>
                  <div>
                    <strong>{t("home.quick.dev")}</strong>
                    <small>{t("home.quick.dev.sub")}</small>
                  </div>
                  <span>{t("home.open")}</span>
                </button>
              </div>
            </section>
            <section className="activity-panel">
              <div className="section-title">
                <div>
                  <span className="section-kicker">{t("home.activity.kicker")}</span>
                  <h2>{t("home.activity.title")}</h2>
                </div>
                <button onClick={() => setPage("Code & Tools")}>
                  {t("home.activity.all")}
                </button>
              </div>
              <div className="empty-activity">
                <Gauge />
                <div>
                  <strong>{t("home.activity.empty.title")}</strong>
                  <p>{t("home.activity.empty.body")}</p>
                </div>
              </div>
            </section>
          </>
        ) : page === "AI Chat" ? (
          chat
        ) : page === "Sicherheit" ? (
          <SecurityPanel session={session} />
        ) : page === "Wissen & Pfade" ? (
          <KnowledgePanel />
        ) : page === "Freigaben" ? (
          <section className="workspace">
            <ApprovalsPanel
              pendingSends={egressPreview ? 1 : 0}
              onReview={() => setPage("AI Chat")}
            />
          </section>
        ) : page === "API & Einstellungen" ? (
          <section className="workspace">
            <p className="eyebrow">{t("settings.eyebrow")}</p>
            <h1>{t("nav.settings")}</h1>
            <p>{t("settings.intro")}</p>
            <button className="secondary" onClick={() => setShowBudget(true)}>
              {t("budget.open")}
            </button>
            <button className="secondary" onClick={() => setShowMarkings(true)}>
              Kennzeichnungen verwalten
            </button>
            <div className="settings">
              {providers.map((p) => (
                <article key={p.id}>
                  <div>
                    <h3>{p.name}</h3>
                    <span className={p.local || p.configured ? "ok" : "muted"}>
                      {p.local
                        ? status?.ollama_available
                          ? t("settings.ollama.on")
                          : t("settings.ollama.off")
                        : p.configured
                          ? t("settings.state.configured")
                          : t("settings.state.unconfigured")}
                    </span>
                  </div>
                  {!p.local && (
                    <>
                      <input
                        type="password"
                        autoComplete="new-password"
                        value={keys[p.id] || ""}
                        onChange={(e) =>
                          setKeys((v) => ({ ...v, [p.id]: e.target.value }))
                        }
                        placeholder={
                          p.configured
                            ? t("settings.newkey")
                            : t("settings.enterkey")
                        }
                      />
                      <button
                        disabled={!(keys[p.id] || "").trim()}
                        onClick={() => saveKey(p.id)}
                      >
                        {t("settings.save")}
                      </button>
                      {p.configured && (
                        <button
                          className="danger"
                          onClick={() => removeKey(p.id)}
                        >
                          {t("settings.remove")}
                        </button>
                      )}
                    </>
                  )}
                </article>
              ))}
            </div>
            <AuditPanel />
            {editionHasPro() && <GovernancePanel />}
            {editionHasDefense() && <VsNfdPanel />}
            <LicensePanel />
            {error && <div className="error">{error}</div>}
            {notice && <div className="notice">{notice}</div>}
          </section>
        ) : page === "Developer Agent" ? (
          <DeveloperAgentView
            status={agentStatus}
            runs={agentRuns}
            plan={agentPlan}
            task={agentTask}
            busy={agentBusy}
            error={agentError || agentRefreshError}
            projects={projects}
            selectedProject={selectedProject}
            onSelectProject={(id) => { void inspectProject(id); }}
            onTask={setAgentTask}
            onRefresh={refreshAgent}
            onCreatePlan={createAgentPlan}
            onApprove={approveAgentPlan}
            onCancel={cancelAgent}
            promotionPlan={promotionPlan}
            onPreparePromotion={prepareAgentPromotion}
            onApprovePromotion={approveAgentPromotion}
            onCancelPromotion={() => setPromotionPlan(null)}
            onProjects={() => setPage("Projekte")}
          />
        ) : page === "Code & Tools" ? (
          <section className="workspace">
            <p className="eyebrow">{t("dev.ws.eyebrow")}</p>
            <h1>Code & Tools</h1>
            <div className="toolgrid">
              {status &&
                Object.entries({
                  Git: status.git_available,
                  Node: status.node_available,
                  Rust: status.rust_available,
                  Ollama: status.ollama_available,
                }).map(([n, v]) => (
                  <article key={n}>
                    <strong>{n}</strong>
                    <span className={v ? "ok" : "muted"}>
                      {v ? t("dev.tool.available") : t("dev.tool.missing")}
                    </span>
                  </article>
                ))}
            </div>
            <div className="project-picker">
              <label>
                {t("dev.ws.activeproject")}
                <select
                  value={selectedProject}
                  onChange={(e) => {
                    setDevPlan(null);
                    setDevAction(null);
                    inspectProject(e.target.value);
                  }}
                >
                  <option value="">{t("dev.project.choose")}</option>
                  {projects.map((p) => (
                    <option value={p.id} key={p.id}>
                      {p.name}
                    </option>
                  ))}
                </select>
              </label>
              <button
                disabled={!selectedProject}
                onClick={() => inspectProject(selectedProject)}
              >
                {t("dev.ws.gitrefresh")}
              </button>
            </div>
            {workspace ? (
              <>
                <div className="gitpanel">
                  <div>
                    <span>Workspace</span>
                    <strong>{workspace.path}</strong>
                  </div>
                  <div>
                    <span>Repository</span>
                    <strong
                      className={workspace.is_git_repository ? "ok" : "muted"}
                    >
                      {workspace.is_git_repository
                        ? t("dev.ws.gitdetected")
                        : t("dev.ws.nogit")}
                    </strong>
                  </div>
                  <div>
                    <span>Branch</span>
                    <strong>{workspace.branch || "–"}</strong>
                  </div>
                  <h3>{t("dev.ws.localchanges")}</h3>
                  <pre>
                    {workspace.changed_files.length
                      ? workspace.changed_files.join("\n")
                      : t("dev.ws.clean")}
                  </pre>
                </div>
                <div className="dev-actions">
                  <h2>{t("dev.ws.actions.title")}</h2>
                  <p>{t("dev.ws.actions.body")}</p>
                  <div className="action-buttons">
                    <button
                      disabled={
                        !!devBusy || !!devPlan || !workspace.is_git_repository
                      }
                      onClick={() => planDeveloperAction("git_diff")}
                    >
                      {t("dev.ws.plan.gitdiff")}
                    </button>
                    <button
                      disabled={!!devBusy || !!devPlan}
                      onClick={() => planDeveloperAction("frontend_build")}
                    >
                      {t("dev.ws.plan.frontend")}
                    </button>
                    <button
                      disabled={!!devBusy || !!devPlan}
                      onClick={() => planDeveloperAction("rust_test")}
                    >
                      {t("dev.ws.plan.rust")}
                    </button>
                  </div>
                  {devBusy.startsWith("plan:") && (
                    <span className="running">
                      {t("dev.ws.preparing")}
                    </span>
                  )}
                  {devPlan && (
                    <section className="action-approval">
                      <div className="approval-heading">
                        <div>
                          <span className="approval-step">
                            {t("dev.approval.required")}
                          </span>
                          <h3>{devPlan.action}</h3>
                        </div>
                        <span
                          className={`risk risk-${devPlan.risk.toLowerCase()}`}
                        >
                          {devPlan.risk}
                        </span>
                      </div>
                      <dl>
                        <div>
                          <dt>{t("dev.ws.command")}</dt>
                          <dd>
                            <code>{devPlan.command}</code>
                          </dd>
                        </div>
                        <div>
                          <dt>Workspace</dt>
                          <dd>{devPlan.workspace}</dd>
                        </div>
                        <div>
                          <dt>{t("dev.ws.validuntil")}</dt>
                          <dd>
                            {new Date(devPlan.expires_at).toLocaleString(
                              "de-CH",
                            )}
                          </dd>
                        </div>
                      </dl>
                      <p>{t("dev.ws.actionnote")}</p>
                      <div className="approval-buttons">
                        <button
                          className="approve"
                          disabled={!!devBusy}
                          onClick={executeDeveloperAction}
                        >
                          {devBusy
                            ? t("dev.ws.executing")
                            : t("dev.ws.approve")}
                        </button>
                        <button
                          className="cancel"
                          disabled={!!devBusy}
                          onClick={cancelDeveloperAction}
                        >
                          {t("common.cancel")}
                        </button>
                      </div>
                    </section>
                  )}
                  {devBusy.startsWith("execute:") && (
                    <span className="running">
                      {t("dev.ws.running", { action: devPlan?.action || "" })}
                    </span>
                  )}
                  {devAction && (
                    <section
                      className={
                        devAction.success
                          ? "action-result success"
                          : "action-result failure"
                      }
                    >
                      <div className="result-heading">
                        <strong>
                          {devAction.success
                            ? t("dev.ws.success")
                            : t("dev.ws.failure")}
                        </strong>
                        <span>{devAction.action}</span>
                      </div>
                      <h3>{t("dev.ws.resultlogs")}</h3>
                      <pre>{devAction.output || t("dev.ws.nooutput")}</pre>
                    </section>
                  )}
                </div>
              </>
            ) : (
              <div className="pending">
                <h2>{t("dev.ws.pick.title")}</h2>
                <p>{t("dev.ws.pick.body")}</p>
              </div>
            )}
            {error && <div className="error">{error}</div>}
            {notice && <div className="notice">{notice}</div>}
          </section>
        ) : (
          <section className="workspace">
            <p className="eyebrow">{t("proj.eyebrow")}</p>
            <h1>{t("nav.projects")}</h1>
            <p>{t("proj.intro")}</p>
            <div className="project-form">
              <input
                value={projectName}
                onChange={(e) => setProjectName(e.target.value)}
                placeholder={t("proj.name")}
              />
              <div className="path-row">
                <input
                  value={workspacePath}
                  readOnly
                  placeholder={t("proj.pathph")}
                />
                <button onClick={chooseWorkspace}>{t("proj.choosefolder")}</button>
              </div>
              <button className="primary" onClick={createProject}>
                {t("proj.create")}
              </button>
            </div>
            {error && <div className="error">{error}</div>}
            {notice && <div className="notice">{notice}</div>}
            <div className="project-list">
              {projects.length === 0 ? (
                <div className="pending">
                  <h2>{t("proj.empty.title")}</h2>
                  <p>{t("proj.empty.body")}</p>
                </div>
              ) : (
                projects.map((p) => (
                  <article key={p.id}>
                    <div>
                      <h3>{p.name}</h3>
                      <span>{p.workspace_path}</span>
                    </div>
                    <button
                      onClick={() => {
                        setPage("Code & Tools");
                        inspectProject(p.id);
                      }}
                    >
                      {t("home.open")}
                    </button>
                    <button
                      className="danger"
                      onClick={() => removeProject(p.id)}
                    >
                      {t("proj.remove")}
                    </button>
                  </article>
                ))
              )}
            </div>
          </section>
        )}
      </main>
      {egressPreview && (
        <EgressPreviewDialog
          preview={egressPreview}
          onConfirm={confirmEgress}
          onCancel={cancelEgress}
        />
      )}
      {showBudget && <BudgetSettingsDialog onClose={() => setShowBudget(false)} />}
      {showMarkings && <ClassificationDialog onClose={() => setShowMarkings(false)} />}
    </div>
  );
}

type AgentViewProps = {
  status: AgentAvailability | null; runs: AgentRun[]; plan: AgentPlan | null; task: string; busy: string; error: string;
  promotionPlan: PromotionPlan | null;
  projects: Project[]; selectedProject: string; onSelectProject:(id:string)=>void; onTask:(task:string)=>void;
  onRefresh:()=>void; onCreatePlan:()=>void; onApprove:()=>void; onCancel:(runId?:string)=>void; onProjects:()=>void;
  onPreparePromotion:(runId:string)=>void; onApprovePromotion:()=>void; onCancelPromotion:()=>void;
};

function DeveloperAgentView(props:AgentViewProps) {
  const {status,runs,plan,promotionPlan,task,busy,error,projects,selectedProject}=props;
  const t = useT();
  return <section className="workspace agent-page">
    <div className="agent-title"><div><p className="eyebrow">{t("dev.agent.eyebrow")}</p><h1>Developer Agent</h1><p>{t("dev.agent.intro")}</p></div><div className={`agent-availability ${status?.available?'available':'unavailable'}`}><span/><div><strong>{status?.available?t("dev.agent.ready"):t("dev.agent.unavailable")}</strong><small>{status?.adapter?`${status.adapter}${status.version?` · ${status.version}`:''}`:(status?.message||t("dev.agent.pickstatus"))}</small></div></div></div>
    <div className="project-picker"><label>{t("dev.project.label")}<select value={selectedProject} onChange={e=>props.onSelectProject(e.target.value)}><option value="">{t("dev.project.choose")}</option>{projects.map(p=><option value={p.id} key={p.id}>{p.name}</option>)}</select></label><button disabled={!selectedProject||!!busy} onClick={props.onRefresh}>{t("dev.agent.checkstatus")}</button></div>
    {!selectedProject?<div className="pending agent-onboarding"><FolderKanban/><div><h2>{t("dev.agent.onboard.title")}</h2><p>{t("dev.agent.onboard.body")}</p></div><button onClick={props.onProjects}>{t("dev.agent.toprojects")}</button></div>:<>
      <section className="agent-task-card"><div className="card-heading"><span className="agent-card-icon"><ListChecks/></span><div><span className="section-kicker">{t("dev.agent.task.kicker")}</span><h2>{t("dev.agent.task.title")}</h2></div></div><textarea value={task} onChange={e=>props.onTask(e.target.value)} disabled={!status?.available||!!busy||!!plan} placeholder={status?.available?t("dev.agent.task.placeholder"):t("dev.agent.task.unavailable")}/><div className="agent-task-footer"><span><ShieldCheck/>{t("dev.agent.task.note")}</span><button disabled={!status?.available||!task.trim()||!!busy||!!plan} onClick={props.onCreatePlan}><Play/>{busy==='planning'?t("dev.agent.task.preparing"):t("dev.agent.task.prepare")}</button></div></section>
      {plan&&<section className="agent-plan"><div className="agent-plan-head"><div><span className="approval-step">{t("dev.approval.required")}</span><h2>{plan.summary||plan.task||t("dev.agent.plan.fallback")}</h2></div><span className={`risk risk-${(plan.risk||'medium').toLowerCase()}`}>{plan.risk||t("dev.risk.medium")}</span></div><div className="agent-plan-grid"><div><h3><ListChecks/>{t("dev.agent.plan.steps")}</h3><ol>{(plan.steps||[]).length?(plan.steps||[]).map((step,i)=><li key={i}>{typeof step==='string'?step:(step.title||step.description||t("dev.agent.plan.step",{n:i+1}))}</li>):<li>{t("dev.agent.plan.nosteps")}</li>}</ol></div><div><h3><FileDiff/>{t("dev.agent.plan.files")}</h3><ul>{(plan.files||[]).length?(plan.files||[]).map(file=><li key={file}><code>{file}</code></li>):<li>{t("dev.agent.plan.nofiles")}</li>}</ul></div></div>{plan.diff&&<div className="agent-diff"><h3>{t("dev.agent.plan.diff")}</h3><pre>{plan.diff}</pre></div>}<div className="approval-note"><ShieldAlert/><span>{t("dev.agent.plan.note")}</span></div><div className="approval-buttons"><button className="approve" disabled={!!busy} onClick={props.onApprove}><ShieldCheck/>{t("dev.agent.plan.approve")}</button><button className="cancel" disabled={!!busy} onClick={()=>props.onCancel()}><XCircle/>{t("dev.reject")}</button></div></section>}
      {promotionPlan&&<section className="promotion-plan"><div className="agent-plan-head"><div><span className="approval-step">{t("dev.promo.required")}</span><h2>{promotionPlan.summary||t("dev.promo.fallback")}</h2></div><span className={`risk risk-${(promotionPlan.risk||'high').toLowerCase()}`}>{promotionPlan.risk||t("dev.risk.high")}</span></div><p>{t("dev.promo.body")}</p>{(promotionPlan.target_branch||promotionPlan.candidate_head)&&<dl className="promotion-binding"><div><dt>{t("dev.promo.target")}</dt><dd>{promotionPlan.target_branch||'Stable'}</dd></div><div><dt>{t("dev.promo.candidate")}</dt><dd><code>{promotionPlan.candidate_head||t("dev.promo.bound")}</code></dd></div></dl>}{promotionPlan.files&&promotionPlan.files.length>0&&<div className="promotion-files"><strong>{t("dev.promo.files")}</strong><code>{promotionPlan.files.join('\n')}</code></div>}{promotionPlan.diff&&<details className="promotion-diff"><summary>{t("dev.promo.showdiff")}</summary><pre>{promotionPlan.diff}</pre></details>}<div className="approval-note"><ShieldAlert/><span>{t("dev.promo.note")}</span></div><div className="approval-buttons"><button className="approve" disabled={!!busy} onClick={props.onApprovePromotion}><GitBranch/>{busy==='promoting'?t("dev.promo.running"):t("dev.promo.do")}</button><button className="cancel" disabled={!!busy} onClick={props.onCancelPromotion}><XCircle/>{t("common.cancel")}</button></div></section>}
      <section className="agent-runs"><div className="section-title"><div><span className="section-kicker">{t("dev.runs.kicker")}</span><h2>{t("dev.runs.title")}</h2></div><button disabled={!!busy} onClick={props.onRefresh}>{t("audit.reload")}</button></div>{runs.length===0?<div className="empty-activity"><Gauge/><div><strong>{t("home.activity.empty.title")}</strong><p>{t("dev.runs.empty.body")}</p></div></div>:runs.map(run=>{const changedFiles=run.changed_files||run.files||[];const result=run.error||run.result||run.test_output||run.message;const succeeded=['completed','success','succeeded','promoted'].includes(run.status);const promotable=['completed','success','succeeded','awaiting_promotion'].includes(run.status);return <article className="agent-run" key={run.id}><div className="run-summary"><span className={`run-state ${run.status}`}>{succeeded?<CheckCircle2/>:['failed','error'].includes(run.status)?<XCircle/>:<Activity/>}</span><div><strong>{run.task||run.summary||t("dev.runs.item",{id:run.id})}</strong><small>{run.updated_at||run.created_at?new Date(run.updated_at||run.created_at||'').toLocaleString('de-CH'):run.id}</small></div><b>{run.status}</b>{['starting','running','planning','executing','testing'].includes(run.status)&&<button className="stop-run" disabled={!!busy&&busy!=='approving'} onClick={()=>props.onCancel(run.id)}><CircleStop/>{t("dev.stop")}</button>}{run.status==='cancelling'&&<span role="status">{t("dev.cancelling")}</span>}{promotable&&!run.promoted&&<button className="promote-run" disabled={!!busy||!!promotionPlan} onClick={()=>props.onPreparePromotion(run.id)}><GitBranch/>{busy==='preparing-promotion'?t("dev.checking"):run.status==='awaiting_promotion'?t("dev.promo.recheck"):t("dev.promo.into")}</button>}</div>{run.activities&&run.activities.length>0&&<div className="agent-timeline">{run.activities.map((event,i)=><div key={event.id||i}><span/><p><strong>{event.title||event.kind||t("dev.runs.activity")}</strong><small>{event.message}{event.at?` · ${new Date(event.at).toLocaleTimeString('de-CH')}`:''}</small></p></div>)}</div>}{changedFiles.length>0&&<div className="run-files"><strong>{t("dev.files.changed")}</strong><code>{changedFiles.join('\n')}</code></div>}{result&&<div className={`run-result ${run.error?'failed':''}`}><strong>{run.error?t("dev.error"):t("dev.runs.result")}</strong><pre>{result}</pre></div>}{run.diff&&<details className="run-diff"><summary>{t("dev.runs.showdiff")}</summary><pre>{run.diff}</pre></details>}</article>})}</section>
    </>}{error&&<div className="error"><strong>{t("dev.agent.failed")}</strong><div>{error}</div></div>}
  </section>;
}
