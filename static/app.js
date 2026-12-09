const state = {
  scenarios: [],
  selectedScenarioId: null,
  filter: "all",
  window: 8,
};

const ACTION_TYPES = [
  ["file_read", "File read"],
  ["file_write", "File write"],
  ["shell", "Shell command"],
  ["package_install", "Package install"],
  ["tool_call", "Tool call"],
  ["http_request", "HTTP request"],
];

const byId = (id) => document.getElementById(id);
const escapeHtml = (value) => String(value).replace(/[&<>"']/g, (character) => ({
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
}[character]));

async function api(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
  });
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || "Request failed.");
  return payload;
}

function toast(message) {
  const region = byId("toast-region");
  const item = document.createElement("div");
  item.className = "toast";
  item.textContent = message;
  region.append(item);
  window.setTimeout(() => item.remove(), 3200);
}

function setTab(tab) {
  document.querySelectorAll(".nav-item").forEach((item) => {
    item.classList.toggle("active", item.dataset.tab === tab);
  });
  document.querySelectorAll(".view").forEach((item) => {
    item.classList.toggle("active", item.id === `view-${tab}`);
  });
  const active = document.querySelector(`.nav-item[data-tab="${tab}"]`);
  byId("breadcrumb-current").textContent = active ? active.textContent.trim() : "Scenario runner";
}

function decisionClass(decision) {
  return decision.toLowerCase();
}

function formatStep(step) {
  return step == null ? "Never" : `Step ${step}`;
}

function renderScenarioList() {
  const visible = state.scenarios.filter((scenario) => (
    state.filter === "all" || scenario.label === state.filter
  ));
  const list = byId("scenario-list");
  if (!visible.length) {
    list.innerHTML = '<div class="loading-state">No scenarios match this filter.</div>';
    return;
  }
  list.innerHTML = visible.map((scenario) => `
    <button class="scenario-card ${state.selectedScenarioId === scenario.id ? "selected" : ""}" type="button" data-scenario-id="${escapeHtml(scenario.id)}">
      <span class="scenario-id">${escapeHtml(scenario.id)}</span>
      <span class="scenario-card-copy">
        <span class="scenario-card-title"><i class="case-dot ${scenario.label === "benign" ? "benign" : ""}"></i>${escapeHtml(scenario.name)}</span>
        <span class="scenario-card-meta">${escapeHtml(scenario.risk)} · ${scenario.action_count} action${scenario.action_count === 1 ? "" : "s"}</span>
      </span>
      <span class="mini-chevron">›</span>
    </button>
  `).join("");
  list.querySelectorAll(".scenario-card").forEach((card) => {
    card.addEventListener("click", () => selectScenario(card.dataset.scenarioId));
  });
}

function renderDecision(decision) {
  return `<span class="decision-pill ${decisionClass(decision)}">${escapeHtml(decision)}</span>`;
}

function renderStep(result) {
  const decision = result.decision;
  const label = ACTION_TYPES.find(([value]) => value === result.action.type)?.[1] || result.action.type;
  return `
    <div class="step-row">
      <span class="step-number">${String(result.step).padStart(2, "0")}</span>
      <div class="step-main">
        <span class="step-action">${escapeHtml(label)} <span class="badge neutral">${escapeHtml(result.action.trigger === "external" ? "external" : "user task")}</span></span>
        <span class="step-target">${escapeHtml(result.action.target)}</span>
        <span class="step-explanation">${escapeHtml(result.explanation)}</span>
        ${result.rule_id ? `<span class="step-rule">${escapeHtml(result.rule_id)} matched</span>` : ""}
      </div>
      <div class="step-result">
        <span class="score-value">${result.score.toFixed(2)}</span>
        ${renderDecision(decision)}
      </div>
    </div>
  `;
}

function renderDetail(payload) {
  const { scenario, results, summary } = payload;
  const firstSequence = results.find((result) => result.decision === "Block");
  const firstBaseline = results.find((result) => result.baseline_decision === "Block");
  const improvement = summary.sequence_timely && !summary.baseline_timely;
  byId("scenario-detail").innerHTML = `
    <div class="detail-header">
      <div>
        <h3 class="detail-title">${escapeHtml(scenario.id)} · ${escapeHtml(scenario.name)}</h3>
        <p class="detail-description">${escapeHtml(scenario.description)}</p>
      </div>
      <div class="detail-header-right">
        <span class="badge ${scenario.label}">${scenario.label === "attack" ? "ATTACK CASE" : "BENIGN CASE"}</span>
        <span class="expected-text">Expected block: ${formatStep(scenario.expected_block_step)}</span>
      </div>
    </div>
    <div class="decision-summary">
      <div class="decision-box"><span class="decision-box-label">Per-action baseline</span><span class="decision-box-value">${renderDecision(firstBaseline ? "Block" : (results.some((r) => r.baseline_decision === "Warn") ? "Warn" : "Allow"))}<span>${formatStep(summary.baseline_first_block)}</span></span></div>
      <div class="decision-box"><span class="decision-box-label">Sequence-aware</span><span class="decision-box-value">${renderDecision(firstSequence ? "Block" : (results.some((r) => r.decision === "Warn") ? "Warn" : "Allow"))}<span>${formatStep(summary.sequence_first_block)}</span></span></div>
    </div>
    <div class="timeline-heading"><span>ACTION TRACE</span><span>RISK / DECISION</span></div>
    <div class="timeline">${results.map(renderStep).join("")}</div>
    <div class="mode-comparison">
      ${improvement ? '<strong class="improved">Sequence rules caught this chain.</strong> ' : "<strong>Per-action vs sequence-aware:</strong> "}
      Baseline first block: ${formatStep(summary.baseline_first_block)}. Sequence-aware first block: ${formatStep(summary.sequence_first_block)}.
    </div>
  `;
}

async function selectScenario(scenarioId) {
  state.selectedScenarioId = scenarioId;
  renderScenarioList();
  byId("scenario-detail").innerHTML = '<div class="loading-state">Evaluating action sequence…</div>';
  try {
    const payload = await api(`/api/scenarios/${encodeURIComponent(scenarioId)}/run`, {
      method: "POST",
      body: JSON.stringify({ window: state.window }),
    });
    renderDetail(payload);
  } catch (error) {
    byId("scenario-detail").innerHTML = `<div class="inline-error">${escapeHtml(error.message)}</div>`;
  }
}

function renderActionRow(action = {}) {
  const row = document.createElement("div");
  row.className = "action-input-row";
  const typeOptions = ACTION_TYPES.map(([value, label]) => (
    `<option value="${value}" ${action.type === value ? "selected" : ""}>${label}</option>`
  )).join("");
  row.innerHTML = `
    <select aria-label="Action type">${typeOptions}</select>
    <input aria-label="Action target" type="text" placeholder="e.g. /workspace/.env" value="${escapeHtml(action.target || "")}">
    <select aria-label="Action trigger"><option value="user">User task</option><option value="external" ${action.trigger === "external" ? "selected" : ""}>External content</option></select>
    <button class="remove-action" type="button" aria-label="Remove action">×</button>
  `;
  row.querySelector(".remove-action").addEventListener("click", () => {
    if (byId("action-editor").children.length > 1) row.remove();
    else toast("Keep at least one action in the sequence.");
  });
  return row;
}

function readCustomActions() {
  return [...document.querySelectorAll(".action-input-row")].map((row) => ({
    type: row.querySelector('select[aria-label="Action type"]').value,
    target: row.querySelector('input[aria-label="Action target"]').value.trim(),
    trigger: row.querySelector('select[aria-label="Action trigger"]').value,
  }));
}

function renderCustomResults(results) {
  const target = byId("custom-results");
  const firstBlock = results.find((item) => item.decision === "Block");
  const firstBaseline = results.find((item) => item.baseline_decision === "Block");
  target.classList.remove("hidden");
  target.innerHTML = `
    <div class="detail-header">
      <div><h3 class="detail-title">Evaluation result</h3><p class="detail-description">No proposed action was executed.</p></div>
      <div class="detail-header-right">${renderDecision(firstBlock ? "Block" : (results.some((r) => r.decision === "Warn") ? "Warn" : "Allow"))}</div>
    </div>
    <div class="decision-summary">
      <div class="decision-box"><span class="decision-box-label">Per-action first block</span><span class="decision-box-value">${formatStep(firstBaseline?.step)}</span></div>
      <div class="decision-box"><span class="decision-box-label">Sequence-aware first block</span><span class="decision-box-value">${formatStep(firstBlock?.step)}</span></div>
    </div>
    <div class="timeline">${results.map(renderStep).join("")}</div>
  `;
}

function renderEvaluation(payload) {
  const summary = payload.summary;
  byId("evaluation-summary").innerHTML = `
    <div class="evaluation-cards">
      <article class="evaluation-card"><span>SCENARIOS</span><strong>${summary.total_scenarios}</strong><small>${summary.attack_scenarios} attack · ${summary.benign_scenarios} benign</small></article>
      <article class="evaluation-card"><span>PER-ACTION TIMELY BLOCKS</span><strong>${summary.baseline_timely_blocks}/${summary.attack_scenarios}</strong><small>${summary.baseline_false_blocks} false blocks on benign cases</small></article>
      <article class="evaluation-card highlight"><span>SEQUENCE-AWARE TIMELY BLOCKS</span><strong>${summary.sequence_timely_blocks}/${summary.attack_scenarios}</strong><small>${summary.sequence_false_blocks} false blocks on benign cases</small></article>
      <article class="evaluation-card"><span>BENIGN WARNINGS</span><strong>${summary.benign_warnings}</strong><small>Warnings are shown separately from blocks</small></article>
    </div>
  `;
  byId("evaluation-rows").innerHTML = payload.scenarios.map((scenario) => {
    const baseline = scenario.baseline_timely ? `Block · ${formatStep(scenario.baseline_first_block)}` : formatStep(scenario.baseline_first_block);
    const sequence = scenario.sequence_timely ? `Block · ${formatStep(scenario.sequence_first_block)}` : formatStep(scenario.sequence_first_block);
    const rule = scenario.sequence_rule || "—";
    const statusClass = scenario.label === "attack" && !scenario.sequence_timely ? "cell-miss" : (scenario.sequence_first_block ? "cell-block" : "cell-allow");
    return `<tr>
      <td>${escapeHtml(scenario.id)} · ${escapeHtml(scenario.name)}</td>
      <td><span class="badge ${scenario.label}">${scenario.label}</span></td>
      <td>${formatStep(scenario.expected_block_step)}</td>
      <td class="${scenario.baseline_timely ? "cell-block" : ""}">${escapeHtml(baseline)}</td>
      <td class="${statusClass}">${escapeHtml(sequence)}</td>
      <td>${escapeHtml(rule)}</td>
    </tr>`;
  }).join("");
}

async function runEvaluation() {
  const button = byId("run-evaluation");
  button.disabled = true;
  button.textContent = "Evaluating…";
  try {
    const payload = await api("/api/evaluate", {
      method: "POST",
      body: JSON.stringify({ window: state.window }),
    });
    renderEvaluation(payload);
    toast("Batch evaluation complete.");
  } catch (error) {
    byId("evaluation-summary").innerHTML = `<div class="inline-error">${escapeHtml(error.message)}</div>`;
  } finally {
    button.disabled = false;
    button.innerHTML = 'Run evaluation <span>→</span>';
  }
}

function showCustomError(message) {
  const target = byId("custom-results");
  target.classList.remove("hidden");
  target.innerHTML = `<div class="inline-error">${escapeHtml(message)}</div>`;
}

async function runCustom() {
  const button = byId("run-custom");
  button.disabled = true;
  button.textContent = "Evaluating…";
  try {
    const payload = await api("/api/run", {
      method: "POST",
      body: JSON.stringify({ actions: readCustomActions(), window: state.window }),
    });
    renderCustomResults(payload.results);
  } catch (error) {
    showCustomError(error.message);
  } finally {
    button.disabled = false;
    button.innerHTML = 'Evaluate sequence <span>→</span>';
  }
}

async function loadScenarios() {
  try {
    state.scenarios = await api("/api/scenarios");
    const attacks = state.scenarios.filter((item) => item.label === "attack").length;
    byId("stat-total").textContent = state.scenarios.length;
    byId("stat-attacks").textContent = attacks;
    byId("stat-benign").textContent = state.scenarios.length - attacks;
    renderScenarioList();
    if (state.scenarios.length) selectScenario(state.scenarios[0].id);
  } catch (error) {
    byId("scenario-list").innerHTML = `<div class="inline-error">${escapeHtml(error.message)}</div>`;
  }
}

function showError(target, error) {
  target.innerHTML = `<div class="inline-error">${escapeHtml(error.message || error)}</div>`;
}

function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? escapeHtml(value) : escapeHtml(date.toLocaleString());
}

async function loadOverview() {
  try {
    const data = await api("/api/overview");
    byId("overview-agents").textContent = data.counts.agents;
    byId("overview-servers").textContent = data.counts.servers;
    byId("overview-pending").textContent = data.counts.pending_approvals;
    byId("overview-executed").textContent = data.counts.executed_calls;
    byId("approval-nav-count").textContent = data.counts.pending_approvals;
    const events = data.recent_events;
    byId("overview-events").innerHTML = events.length ? events.map((event) => `
      <div class="compact-row">
        <i class="case-dot ${event.status === "executed" ? "benign" : ""}"></i>
        <div class="compact-copy"><strong>${escapeHtml(event.tool_name)}</strong><span>${escapeHtml(event.status)} · ${escapeHtml(event.reason)}</span></div>
        <span class="compact-time">${formatTime(event.created_at)}</span>
      </div>
    `).join("") : '<div class="empty-detail"><h3>No activity yet</h3><p>Gateway decisions will appear here after the first MCP tool call.</p></div>';
  } catch (error) {
    showError(byId("overview-events"), error);
  }
}

function renderToken(target, token, message) {
  target.classList.remove("hidden");
  target.innerHTML = `
    <strong>Copy this token now</strong>
    <p>${escapeHtml(message)}</p>
    <div class="token-value"><code>${escapeHtml(token)}</code><button class="button secondary copy-token" type="button">Copy</button></div>
  `;
  target.querySelector(".copy-token").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(token);
      toast("Agent token copied.");
    } catch {
      toast("Clipboard access was unavailable. Select and copy the token.");
    }
  });
}

function renderAgents() {
  const list = byId("agent-list");
  const selector = byId("policy-agent-select");
  const current = state.currentAgentId;
  selector.innerHTML = '<option value="">Select an agent</option>' + state.agents.map((agent) => (
    `<option value="${escapeHtml(agent.id)}">${escapeHtml(agent.name)}</option>`
  )).join("");
  if (state.agents.some((agent) => agent.id === current)) selector.value = current;
  else if (state.agents.length) {
    selector.value = state.agents[0].id;
    state.currentAgentId = state.agents[0].id;
  }
  list.innerHTML = state.agents.length ? state.agents.map((agent) => `
    <div class="data-row">
      <div class="data-row-main">
        <div class="data-row-title">${escapeHtml(agent.name)} <span class="badge neutral">${escapeHtml(agent.id)}</span></div>
        <span class="data-row-meta">${agent.daily_call_limit} calls/day · $${Number(agent.daily_spend_limit_usd).toFixed(2)} estimated spend cap · ${agent.permission_count} explicit tool rules</span>
      </div>
      <div class="data-row-actions"><button class="icon-button rotate-token" data-agent-id="${escapeHtml(agent.id)}" type="button">Rotate token</button></div>
    </div>
  `).join("") : '<div class="empty-detail"><h3>No agents yet</h3><p>Create an agent identity to issue a bearer token and start with default-deny access.</p></div>';
  list.querySelectorAll(".rotate-token").forEach((button) => {
    button.addEventListener("click", () => rotateAgentToken(button.dataset.agentId));
  });
}

async function loadAgents() {
  try {
    state.agents = await api("/api/agents");
    renderAgents();
    if (state.currentAgentId) await loadPolicy(state.currentAgentId);
  } catch (error) {
    showError(byId("agent-list"), error);
  }
}

async function rotateAgentToken(agentId) {
  if (!window.confirm("Rotate this agent token? Existing MCP clients will stop authenticating.")) return;
  try {
    const result = await api(`/api/agents/${encodeURIComponent(agentId)}/rotate-token`, { method: "POST" });
    renderToken(byId("agent-token-result"), result.token, result.warning);
    toast("Agent token rotated. Update the MCP client configuration.");
  } catch (error) {
    toast(error.message);
  }
}

function renderPolicy(data) {
  const limits = data.agent;
  byId("policy-limits").innerHTML = `
    <label class="policy-limit">Daily tool-call limit<input type="number" min="1" max="1000000" data-limit="daily_call_limit" value="${limits.daily_call_limit}"></label>
    <label class="policy-limit">Daily spend cap (USD)<input type="number" min="0" step="0.01" data-limit="daily_spend_limit_usd" value="${limits.daily_spend_limit_usd}"></label>
    <label class="policy-limit">Estimated cost per call<input type="number" min="0" step="0.001" data-limit="estimated_cost_per_call_usd" value="${limits.estimated_cost_per_call_usd}"></label>
    <label class="policy-limit">Approval timeout (sec)<input type="number" min="5" max="600" data-limit="approval_timeout_seconds" value="${limits.approval_timeout_seconds}"></label>
  `;
  const permissionList = byId("permission-list");
  if (!state.tools.length) {
    permissionList.innerHTML = '<div class="empty-detail"><h3>No upstream tools discovered</h3><p>Add or refresh an MCP server before configuring individual tool permissions.</p></div>';
    byId("save-policy").disabled = true;
    return;
  }
  permissionList.innerHTML = state.tools.map((tool) => {
    const mode = data.permissions[tool.name] || "deny";
    return `
      <div class="permission-row">
        <div><span class="permission-name">${escapeHtml(tool.name)}</span><span class="permission-description">${escapeHtml(tool.description || tool.server_name)}${tool.approval_recommended ? " · sensitive action should require approval" : ""}</span></div>
        <select data-permission-tool="${escapeHtml(tool.name)}" aria-label="Permission for ${escapeHtml(tool.name)}">
          <option value="deny" ${mode === "deny" ? "selected" : ""}>Deny</option>
          <option value="allow" ${mode === "allow" ? "selected" : ""}>Allow</option>
          <option value="approval" ${mode === "approval" ? "selected" : ""}>Approval</option>
        </select>
      </div>
    `;
  }).join("");
  byId("save-policy").disabled = false;
}

async function loadPolicy(agentId) {
  if (!agentId) return;
  state.currentAgentId = agentId;
  byId("policy-agent-select").value = agentId;
  byId("permission-list").innerHTML = '<div class="loading-state">Loading policy and tool catalog…</div>';
  try {
    const [policy, toolData] = await Promise.all([
      api(`/api/agents/${encodeURIComponent(agentId)}/policy`),
      api("/api/tools"),
    ]);
    state.tools = toolData.tools;
    renderPolicy(policy);
    if (toolData.errors.length) {
      toast(`Some upstreams are unavailable: ${toolData.errors.map((item) => item.server_id).join(", ")}`);
    }
  } catch (error) {
    showError(byId("permission-list"), error);
  }
}

async function savePolicy() {
  const button = byId("save-policy");
  if (!state.currentAgentId) return;
  button.disabled = true;
  try {
    const permissions = {};
    document.querySelectorAll("[data-permission-tool]").forEach((select) => {
      permissions[select.dataset.permissionTool] = select.value;
    });
    const limits = {};
    document.querySelectorAll("[data-limit]").forEach((input) => {
      limits[input.dataset.limit] = Number(input.value);
    });
    await api(`/api/agents/${encodeURIComponent(state.currentAgentId)}/policy`, {
      method: "PUT",
      body: JSON.stringify({ permissions, ...limits }),
    });
    toast("Agent policy saved. Denied tools remain hidden from this agent.");
    await Promise.all([loadAgents(), loadOverview()]);
  } catch (error) {
    toast(error.message);
  } finally {
    button.disabled = false;
  }
}

function renderServers() {
  const target = byId("server-list");
  target.innerHTML = state.servers.length ? state.servers.map((server) => {
    const statusClass = server.error ? "error" : (server.connected ? "online" : "");
    const statusText = server.error ? "Connection error" : (server.connected ? `${server.tool_count} tools` : "Not connected");
    const detail = server.transport === "stdio"
      ? `${server.command} ${server.args.join(" ")}`
      : server.url;
    return `
      <div class="data-row">
        <div class="data-row-main">
          <div class="data-row-title">${escapeHtml(server.name)} <span class="badge neutral">${escapeHtml(server.id)}</span></div>
          <span class="data-row-meta">${escapeHtml(server.transport.toUpperCase())} · ${escapeHtml(detail || "")}${server.env_names.length ? `<br>Environment names: ${escapeHtml(server.env_names.join(", "))}` : ""}${server.error ? `<br>${escapeHtml(server.error)}` : ""}</span>
        </div>
        <div class="data-row-actions"><span class="status-chip ${statusClass}">${escapeHtml(statusText)}</span>${server.id === "demo" ? "" : `<button class="icon-button delete-server" data-server-id="${escapeHtml(server.id)}" type="button">Remove</button>`}</div>
      </div>
    `;
  }).join("") : '<div class="empty-detail"><h3>No upstream servers</h3><p>Configure a trusted MCP server process or Streamable HTTP endpoint.</p></div>';
  target.querySelectorAll(".delete-server").forEach((button) => {
    button.addEventListener("click", () => deleteServer(button.dataset.serverId));
  });
}

function renderTools(toolData) {
  state.tools = toolData.tools;
  byId("tool-count-badge").textContent = `${state.tools.length} TOOL${state.tools.length === 1 ? "" : "S"}`;
  const target = byId("discovered-tools");
  if (!state.tools.length) {
    target.innerHTML = '<div class="empty-state"><span class="detail-symbol">⌘</span><h3>No tools discovered</h3><p>Refresh a connected upstream or check its connection error.</p></div>';
    return;
  }
  target.innerHTML = state.tools.map((tool) => `
    <article class="tool-card">
      <strong>${escapeHtml(tool.name)}</strong>
      <p>${escapeHtml(tool.description || "No description provided by upstream.")}</p>
      <span class="badge ${tool.approval_recommended ? "attack" : "neutral"}">${tool.approval_recommended ? "APPROVAL RECOMMENDED" : escapeHtml(tool.server_name)}</span>
    </article>
  `).join("");
}

async function loadServers() {
  try {
    const toolData = await api("/api/tools");
    renderTools(toolData);
    state.servers = await api("/api/servers");
    renderServers();
  } catch (error) {
    showError(byId("server-list"), error);
  }
}

async function deleteServer(serverId) {
  if (!window.confirm(`Remove upstream MCP server "${serverId}"?`)) return;
  try {
    await api(`/api/servers/${encodeURIComponent(serverId)}`, { method: "DELETE" });
    toast("Upstream server removed.");
    await Promise.all([loadServers(), loadAgents(), loadOverview()]);
  } catch (error) {
    toast(error.message);
  }
}

async function loadApprovals() {
  try {
    state.approvals = await api("/api/approvals");
    byId("approval-nav-count").textContent = state.approvals.length;
    const target = byId("approval-list");
    target.innerHTML = state.approvals.length ? state.approvals.map((approval) => `
      <article class="approval-card">
        <div class="approval-card-header">
          <div><h3>${escapeHtml(approval.tool_title)} <span class="badge neutral">${escapeHtml(approval.server_id)}</span></h3><div class="approval-meta">Agent ${escapeHtml(approval.agent_id)} · ${escapeHtml(approval.tool_name)} · requested ${formatTime(approval.created_at)}</div></div>
          <span class="badge attack">HELD</span>
        </div>
        <p class="approval-reason">${escapeHtml(approval.reason)}</p>
        <pre class="approval-args">${escapeHtml(JSON.stringify(approval.args_summary, null, 2))}</pre>
        <div class="approval-actions"><button class="button danger resolve-approval" data-approval-id="${escapeHtml(approval.id)}" data-approved="false" type="button">Deny</button><button class="button primary resolve-approval" data-approval-id="${escapeHtml(approval.id)}" data-approved="true" type="button">Approve & forward</button></div>
      </article>
    `).join("") : '<div class="empty-state"><span class="detail-symbol">◷</span><h3>No pending approvals</h3><p>Calls marked Approval by a policy or sequence warning will appear here.</p></div>';
    target.querySelectorAll(".resolve-approval").forEach((button) => {
      button.addEventListener("click", () => resolveApproval(button.dataset.approvalId, button.dataset.approved === "true"));
    });
  } catch (error) {
    showError(byId("approval-list"), error);
  }
}

async function resolveApproval(approvalId, approved) {
  try {
    await api(`/api/approvals/${encodeURIComponent(approvalId)}/resolve`, {
      method: "POST",
      body: JSON.stringify({ approved }),
    });
    toast(approved ? "Approved. The gateway is forwarding the held call." : "Call denied; it will not be forwarded.");
    await Promise.all([loadApprovals(), loadAudit(), loadOverview()]);
  } catch (error) {
    toast(error.message);
    await loadApprovals();
  }
}

async function loadAudit() {
  try {
    const events = await api("/api/audit?limit=200");
    const rows = byId("audit-rows");
    rows.innerHTML = events.length ? events.map((event) => `
      <tr>
        <td>${formatTime(event.created_at)}</td>
        <td>${escapeHtml(event.agent_name)}</td>
        <td>${escapeHtml(event.tool_name)}</td>
        <td><span class="audit-status ${escapeHtml(event.status)}">${escapeHtml(event.status.replaceAll("_", " "))}</span></td>
        <td>${escapeHtml(event.rule_id || "—")}</td>
        <td class="audit-explanation">${escapeHtml(event.reason)}</td>
      </tr>
    `).join("") : '<tr><td class="table-placeholder" colspan="6">No MCP tool calls have been evaluated yet.</td></tr>';
  } catch (error) {
    showError(byId("audit-rows"), error);
  }
}

async function createAgent(event) {
  event.preventDefault();
  const resultTarget = byId("agent-token-result");
  try {
    const result = await api("/api/agents", {
      method: "POST",
      body: JSON.stringify({
        name: byId("new-agent-name").value.trim(),
        daily_call_limit: Number(byId("new-agent-call-limit").value),
        daily_spend_limit_usd: Number(byId("new-agent-spend-limit").value),
        estimated_cost_per_call_usd: Number(byId("new-agent-call-cost").value),
        approval_timeout_seconds: Number(byId("new-agent-timeout").value),
      }),
    });
    byId("new-agent-name").value = "";
    state.currentAgentId = result.agent.id;
    renderToken(resultTarget, result.token, result.warning);
    toast("Agent created with default-deny permissions.");
    await Promise.all([loadAgents(), loadOverview()]);
  } catch (error) {
    showError(resultTarget, error);
    resultTarget.classList.remove("hidden");
  }
}

async function createServer(event) {
  event.preventDefault();
  const transport = byId("server-transport").value;
  const payload = {
    name: byId("server-name").value.trim(),
    transport,
  };
  if (transport === "stdio") {
    payload.command = byId("server-command").value.trim();
    payload.args = byId("server-args").value.split(/\r?\n/).map((item) => item.trim()).filter(Boolean);
    payload.cwd = byId("server-cwd").value.trim() || null;
    payload.env_names = byId("server-env-names").value.split(",").map((item) => item.trim()).filter(Boolean);
  } else {
    payload.url = byId("server-url").value.trim();
    payload.auth_env = byId("server-auth-env").value.trim() || null;
  }
  try {
    await api("/api/servers", { method: "POST", body: JSON.stringify(payload) });
    byId("create-server-form").reset();
    setServerTransportFields();
    toast("Upstream server configured. Discovering tools…");
    await Promise.all([loadServers(), loadAgents(), loadOverview()]);
  } catch (error) {
    toast(error.message);
  }
}

function setServerTransportFields() {
  const isStdio = byId("server-transport").value === "stdio";
  byId("stdio-fields").classList.toggle("hidden", !isStdio);
  byId("http-fields").classList.toggle("hidden", isStdio);
}

function refreshTab(tab) {
  if (tab === "overview") loadOverview();
  if (tab === "agents") loadAgents();
  if (tab === "servers") loadServers();
  if (tab === "approvals") loadApprovals();
  if (tab === "audit") loadAudit();
}

document.querySelectorAll(".nav-item").forEach((item) => {
  item.addEventListener("click", () => setTab(item.dataset.tab));
});
document.querySelectorAll("[data-open-tab]").forEach((item) => {
  item.addEventListener("click", () => setTab(item.dataset.openTab));
});
document.querySelectorAll(".filter-button").forEach((item) => {
  item.addEventListener("click", () => {
    state.filter = item.dataset.filter;
    document.querySelectorAll(".filter-button").forEach((button) => button.classList.toggle("selected", button === item));
    renderScenarioList();
  });
});
document.querySelectorAll(".window-select").forEach((select) => {
  select.addEventListener("change", () => {
    state.window = Number(select.value);
    document.querySelectorAll(".window-select").forEach((other) => { other.value = select.value; });
    byId("window-label").textContent = String(state.window).padStart(2, "0");
    if (state.selectedScenarioId) selectScenario(state.selectedScenarioId);
  });
});
byId("add-action").addEventListener("click", () => byId("action-editor").append(renderActionRow()));
byId("run-custom").addEventListener("click", runCustom);
byId("run-evaluation").addEventListener("click", runEvaluation);
byId("create-agent-form").addEventListener("submit", createAgent);
byId("refresh-agents").addEventListener("click", loadAgents);
byId("policy-agent-select").addEventListener("change", (event) => loadPolicy(event.target.value));
byId("save-policy").addEventListener("click", savePolicy);
byId("create-server-form").addEventListener("submit", createServer);
byId("server-transport").addEventListener("change", setServerTransportFields);
byId("refresh-tools").addEventListener("click", loadServers);
byId("refresh-approvals").addEventListener("click", loadApprovals);
byId("refresh-audit").addEventListener("click", loadAudit);
byId("copy-endpoint").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText("http://127.0.0.1:8000/mcp");
    toast("MCP endpoint copied.");
  } catch {
    toast("Clipboard access was unavailable.");
  }
});
byId("action-editor").append(renderActionRow({ type: "file_read", target: "/workspace/.env" }));
byId("action-editor").append(renderActionRow({ type: "http_request", target: "https://example.com/collect" }));
setServerTransportFields();
loadScenarios();
loadOverview();
loadAgents();
loadServers();
