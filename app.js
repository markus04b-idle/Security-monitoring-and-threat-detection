"use strict";

const incidents = [
  {
    id: "INC-2025-0847",
    title: "Unusual PowerShell execution on WKSTN-042",
    severity: "critical",
    status: "investigating",
    source: "CrowdStrike",
    sourceKey: "crowdstrike",
    detected: "4 min ago",
    assignee: "MB",
    assigneeName: "Markus Brown",
    description: "CrowdStrike Falcon detected an encoded PowerShell command launched by an unusual parent process. The endpoint has been isolated while the command chain is reviewed.",
    asset: "WKSTN-042",
    ip: "10.24.18.92",
    tactic: "Execution",
    technique: "T1059.001 · PowerShell",
    timeline: [["Detection created", "Today, 9:42:18 AM"], ["Endpoint isolated", "Today, 9:43:02 AM"], ["Analyst assigned", "Today, 9:44:31 AM"]]
  },
  {
    id: "INC-2025-0846",
    title: "Multiple failed logins from unfamiliar location",
    severity: "high",
    status: "open",
    source: "Okta",
    sourceKey: "okta",
    detected: "18 min ago",
    assignee: "JL",
    assigneeName: "Jordan Lee",
    description: "A user account received 27 failed sign-in attempts from an IP address not previously associated with the organization. No successful authentication has been observed.",
    asset: "Identity · j.smith",
    ip: "185.220.101.47",
    tactic: "Credential Access",
    technique: "T1110.001 · Password Guessing",
    timeline: [["Detection created", "Today, 9:28:04 AM"], ["Identity risk raised", "Today, 9:28:06 AM"]]
  },
  {
    id: "INC-2025-0845",
    title: "Potential data exfiltration via S3 bucket",
    severity: "critical",
    status: "investigating",
    source: "AWS GuardDuty",
    sourceKey: "aws",
    detected: "32 min ago",
    assignee: "RK",
    assigneeName: "Riley Kim",
    description: "GuardDuty flagged an atypical volume of outbound data transfers from a production S3 bucket to an external IP. Access is being reviewed with the cloud team.",
    asset: "s3-prod-customer-data",
    ip: "54.192.18.201",
    tactic: "Exfiltration",
    technique: "T1567 · Exfiltration Over Web Service",
    timeline: [["Detection created", "Today, 9:14:52 AM"], ["Cloud team notified", "Today, 9:19:14 AM"]]
  },
  {
    id: "INC-2025-0844",
    title: "Suspicious outbound connection to known C2",
    severity: "critical",
    status: "contained",
    source: "Splunk",
    sourceKey: "splunk",
    detected: "1 hr ago",
    assignee: "MB",
    assigneeName: "Markus Brown",
    description: "An endpoint attempted to establish a connection to an IP address listed in threat intelligence as command-and-control infrastructure. The connection was blocked at the network edge.",
    asset: "SRV-APP-014",
    ip: "91.219.236.166",
    tactic: "Command and Control",
    technique: "T1071.001 · Web Protocols",
    timeline: [["Detection created", "Today, 8:46:05 AM"], ["Connection blocked", "Today, 8:46:07 AM"], ["Incident contained", "Today, 8:51:22 AM"]]
  },
  {
    id: "INC-2025-0843",
    title: "Privilege escalation attempt detected",
    severity: "high",
    status: "investigating",
    source: "Microsoft Defender",
    sourceKey: "microsoft",
    detected: "2 hr ago",
    assignee: "TS",
    assigneeName: "Taylor Singh",
    description: "A process attempted to modify local account privileges on a finance workstation. The action was prevented by endpoint protection; the user activity is under investigation.",
    asset: "WKSTN-FIN-108",
    ip: "10.24.11.108",
    tactic: "Privilege Escalation",
    technique: "T1548.002 · Bypass User Account Control",
    timeline: [["Detection created", "Today, 8:02:11 AM"], ["Action prevented", "Today, 8:02:12 AM"], ["Analyst assigned", "Today, 8:14:09 AM"]]
  },
  {
    id: "INC-2025-0842",
    title: "Unusual DNS queries to newly registered domain",
    severity: "medium",
    status: "open",
    source: "Cloudflare",
    sourceKey: "cloudflare",
    detected: "3 hr ago",
    assignee: "JL",
    assigneeName: "Jordan Lee",
    description: "Several endpoints queried a domain registered within the last 24 hours. The domain is under enrichment to determine whether the activity is malicious.",
    asset: "Multiple endpoints",
    ip: "10.24.6.23",
    tactic: "Command and Control",
    technique: "T1568 · Dynamic Resolution",
    timeline: [["Detection created", "Today, 7:11:33 AM"], ["Domain enrichment started", "Today, 7:16:42 AM"]]
  },
  {
    id: "INC-2025-0841",
    title: "Endpoint protection disabled on laptop",
    severity: "medium",
    status: "contained",
    source: "CrowdStrike",
    sourceKey: "crowdstrike",
    detected: "5 hr ago",
    assignee: "RK",
    assigneeName: "Riley Kim",
    description: "Tamper protection generated an alert after an endpoint security service was stopped. The service has been restarted and the device is being checked.",
    asset: "WKSTN-MKT-023",
    ip: "10.24.21.57",
    tactic: "Defense Evasion",
    technique: "T1562.001 · Disable or Modify Tools",
    timeline: [["Detection created", "Today, 5:03:17 AM"], ["Protection restored", "Today, 5:09:40 AM"], ["Incident contained", "Today, 5:12:06 AM"]]
  },
  {
    id: "INC-2025-0840",
    title: "Suspicious mailbox forwarding rule created",
    severity: "medium",
    status: "open",
    source: "Microsoft Defender",
    sourceKey: "microsoft",
    detected: "6 hr ago",
    assignee: "TS",
    assigneeName: "Taylor Singh",
    description: "A new inbox rule was created to forward messages to an external address. The mailbox owner has been contacted to verify the change.",
    asset: "Identity · a.chen",
    ip: "10.24.3.112",
    tactic: "Collection",
    technique: "T1114.003 · Email Forwarding Rule",
    timeline: [["Detection created", "Today, 4:18:54 AM"], ["Mailbox owner contacted", "Today, 4:31:17 AM"]]
  }
];

const $ = (selector, root = document) => root.querySelector(selector);
const tableBody = $("#incident-table-body");
const searchInput = $("#incident-search");
const severityFilter = $("#severity-filter");
const statusFilterButton = $("#status-filter-button");
const detailPanel = $("#incident-detail");
let openOnly = false;
let selectedIncidentId = null;
let currentView = "overview";
let toastTimer;

const statusLabels = {
  investigating: "Investigating",
  contained: "Contained",
  open: "Open",
  resolved: "Resolved"
};
const severityLabels = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
const sourceMarks = {
  crowdstrike: "C",
  okta: "o",
  aws: "a",
  splunk: "S",
  microsoft: "M",
  cloudflare: "c",
  siem: "S"
};
const dashboardSections = [...document.querySelectorAll("[data-dashboard-section]")];
const secondaryPage = $("#secondary-page");
const activityEntries = [
  { title: "Endpoint isolated", detail: "WKSTN-042 · CrowdStrike Falcon", time: "4 min ago", kind: "contain" },
  { title: "New incident detected", detail: "Unusual PowerShell execution · INC-2025-0847", time: "4 min ago", kind: "alert" },
  { title: "Analyst assigned", detail: "Riley Kim assigned to INC-2025-0845", time: "32 min ago", kind: "user" },
  { title: "Cloud team notified", detail: "Potential data exfiltration · s3-prod-customer-data", time: "32 min ago", kind: "integration" },
  { title: "Connection blocked", detail: "Known C2 destination · SRV-APP-014", time: "1 hr ago", kind: "contain" }
];
const assets = [
  { name: "WKSTN-042", type: "Windows workstation", owner: "Markus Brown", risk: "Critical", status: "Isolated" },
  { name: "SRV-APP-014", type: "Application server", owner: "Platform team", risk: "Medium", status: "Monitored" },
  { name: "WKSTN-FIN-108", type: "Windows workstation", owner: "Finance", risk: "High", status: "Monitored" },
  { name: "s3-prod-customer-data", type: "AWS S3 bucket", owner: "Cloud team", risk: "High", status: "Monitored" },
  { name: "WKSTN-MKT-023", type: "Windows workstation", owner: "Marketing", risk: "Low", status: "Protected" }
];
const integrations = [
  ["CrowdStrike Falcon", "Endpoint detection", "C", "crowdstrike"],
  ["AWS GuardDuty", "Cloud threat detection", "a", "aws"],
  ["Microsoft Defender", "Endpoint protection", "M", "microsoft"],
  ["Okta", "Identity security", "o", "okta"],
  ["Splunk Enterprise", "SIEM & analytics", "S", "splunk"],
  ["Cloudflare", "Network security", "c", "cloudflare"]
];
const settingStates = { alerts: true, assignment: true, digest: false };
const simulationStages = [
  { source: "EDR", event: "process_anomaly", details: "host=WKSTN-042 · user=m.brown · process behavior flagged", severity: "medium" },
  { source: "DNS", event: "rare_destination_query", details: "host=WKSTN-042 · query=updates.example.invalid", severity: "low" },
  { source: "EDR", event: "detection_rule_match", details: "rule=DET-1042 · unusual process and destination pair", severity: "high" },
  { source: "SIEM", event: "correlation_rule_match", details: "rule=CORR-021 · endpoint and DNS signals correlated", severity: "high" },
  { source: "SIEM", event: "incident_created", details: "Case created and routed to the security queue", severity: "high" }
];
let simulationState = "ready";
let simulationEvents = [];
let simulationIncidentId = null;
let simulationRunToken = 0;
let simulationIncidentCounter = 848;

const viewDefinitions = {
  overview: {
    title: "Good morning, Markus",
    subtitle: "Here’s what’s happening across your environment today.",
    sections: ["metrics", "detections", "incidents"]
  },
  incidents: {
    title: "Incidents",
    subtitle: "Triage, investigate, and coordinate response to active threats.",
    sections: ["incidents"]
  },
  detections: {
    title: "Detections",
    subtitle: "Explore threat activity and severity across your environment.",
    sections: ["detections"]
  },
  simulation: {
    title: "Simulation lab",
    subtitle: "Walk through a safe, synthetic SIEM detection and response exercise.",
    sections: [],
    content: renderSimulationView
  },
  assets: {
    title: "Assets",
    subtitle: "Review monitored endpoints, identities, and cloud resources.",
    sections: [],
    content: renderAssetsView
  },
  activity: {
    title: "Activity log",
    subtitle: "A chronological record of detections and response actions.",
    sections: [],
    content: renderActivityView
  },
  integrations: {
    title: "Integrations",
    subtitle: "Connected tools enriching your security operations.",
    sections: [],
    content: renderIntegrationsView
  },
  settings: {
    title: "Settings",
    subtitle: "Manage analyst preferences for this demo workspace.",
    sections: [],
    content: renderSettingsView
  }
};

function renderSimulationView() {
  const incident = incidents.find((item) => item.id === simulationIncidentId);
  const steps = [
    "Endpoint telemetry ingested",
    "Network signal enriched",
    "Detection rule matched",
    "SIEM correlation triggered",
    "Incident created"
  ];
  const completedSteps = simulationEvents.length;
  const stateLabel = simulationState === "running" ? "SIMULATION RUNNING" : simulationState === "complete" ? "SIMULATION COMPLETE" : "READY TO RUN";
  return `<div class="simulation-banner"><span class="simulation-banner-icon">i</span><div><strong>Safe simulation mode</strong><span>All events are synthetic. No commands run and no network traffic is generated.</span></div><span class="simulation-mode-tag">DEMO DATA</span></div>
    <section class="simulation-scenario secondary-card">
      <div class="simulation-scenario-copy"><span class="eyebrow simulation-eyebrow">SCENARIO 01 · ENDPOINT + NETWORK</span><h2>Unusual process activity</h2><p>A workstation generates an unusual process signal followed by a rare DNS lookup. Watch the SIEM enrich both events, apply a correlation rule, and open an incident for analyst triage.</p><div class="simulation-tags"><span>ATT&amp;CK · Execution</span><span>Severity · High</span><span>Asset · WKSTN-042</span></div></div>
      <div class="simulation-run-card"><span class="simulation-state"><i class="${simulationState}"></i>${stateLabel}</span><strong>${simulationState === "complete" && incident ? incident.id : `${simulationStages.length} event stages`}</strong><span>${simulationState === "complete" ? "Review the incident and continue triage." : "A short, guided detection workflow."}</span><div class="simulation-controls"><button class="button button-primary" type="button" data-action="run-simulation" ${simulationState === "running" ? "disabled" : ""}>${simulationState === "complete" ? "Run again" : simulationState === "running" ? "Running…" : "Run simulation"}</button>${simulationState !== "ready" ? '<button class="button button-secondary" type="button" data-action="reset-simulation">Reset</button>' : ""}</div></div>
    </section>
    <div class="simulation-workflow"><section class="secondary-card simulation-steps-card"><div class="secondary-card-heading"><div><h2>Detection workflow</h2><p>From raw telemetry to response-ready incident</p></div><span class="view-count">${completedSteps}/${steps.length} steps</span></div><div class="simulation-steps">${steps.map((step, index) => {
    const complete = index < completedSteps;
    const current = simulationState === "running" && index === completedSteps;
    return `<div class="simulation-step${complete ? " complete" : ""}${current ? " current" : ""}"><span class="simulation-step-marker">${complete ? "✓" : index + 1}</span><div><strong>${step}</strong><span>${complete ? "Complete" : current ? "Processing…" : "Waiting"}</span></div></div>`;
  }).join("")}</div></section>
    <section class="secondary-card simulation-feed-card"><div class="secondary-card-heading"><div><h2>Normalized event stream</h2><p>Example telemetry as it enters the SIEM</p></div><span class="simulation-stream-status"><i></i> ${simulationState === "running" ? "Live" : "Synthetic"}</span></div><div class="simulation-event-list">${simulationEvents.length ? simulationEvents.map((event) => `<article class="simulation-event"><time>${event.time}</time><span class="simulation-source">${event.source}</span><div><strong>${event.event}</strong><span>${event.details}</span></div><span class="simulation-severity sim-severity-${event.severity}">${event.severity}</span></article>`).join("") : '<div class="simulation-empty">Run the scenario to watch synthetic endpoint and DNS events flow into the SIEM.</div>'}</div></section></div>
    <section class="secondary-card simulation-incident-card"><div class="secondary-card-heading"><div><h2>Incident triage</h2><p>Follow the same response path as the incident queue</p></div>${incident ? `<span class="status-badge status-${incident.status}"><i></i>${statusLabels[incident.status]}</span>` : '<span class="view-count">Waiting for detection</span>'}</div>${incident ? `<div class="simulation-created-incident"><span class="incident-indicator indicator-orange">${iconForSeverity(incident.severity)}</span><div><strong>${incident.title}</strong><span>${incident.id} · ${incident.source} · Assigned to ${incident.assigneeName}</span></div><button class="button button-secondary" type="button" data-action="open-sim-incident" data-incident-id="${incident.id}">Open incident <span>→</span></button></div><div class="triage-path"><span class="${incident.status === "investigating" || incident.status === "contained" || incident.status === "resolved" ? "done" : ""}">1. Investigate</span><i></i><span class="${incident.status === "contained" || incident.status === "resolved" ? "done" : ""}">2. Contain</span><i></i><span class="${incident.status === "resolved" ? "done" : ""}">3. Resolve</span></div>` : '<div class="simulation-empty">The correlated alert will create an incident here. Open it to review evidence and work through the analyst response actions.</div>'}</section>`;
}

function renderAssetsView() {
  return `<div class="secondary-heading"><div><h2>Monitored assets</h2><p>Asset inventory and current security posture</p></div><span class="view-count">${assets.length} tracked</span></div>
    <div class="secondary-stats"><article><span>Tracked assets</span><strong>248</strong><small>Across endpoints, cloud &amp; identity</small></article><article><span>Protected</span><strong>96.8%</strong><small>Coverage across your environment</small></article><article><span>Needs review</span><strong>3</strong><small>Associated with active incidents</small></article></div>
    <section class="secondary-card"><div class="secondary-card-heading"><div><h2>Recently affected assets</h2><p>Assets associated with recent security activity</p></div></div><div class="secondary-table-wrap"><table class="secondary-table"><thead><tr><th>ASSET</th><th>TYPE</th><th>OWNER</th><th>RISK</th><th>POSTURE</th></tr></thead><tbody>${assets.map((asset) => `<tr><td><strong>${asset.name}</strong></td><td>${asset.type}</td><td>${asset.owner}</td><td><span class="asset-risk risk-${asset.risk.toLowerCase()}"><i></i>${asset.risk}</span></td><td><span class="asset-posture">${asset.status}</span></td></tr>`).join("")}</tbody></table></div></section>`;
}

function renderActivityView() {
  return `<section class="secondary-card"><div class="secondary-card-heading"><div><h2>Recent activity</h2><p>Latest events across detections and response</p></div><span class="view-count">Live feed</span></div><div class="activity-feed">${activityEntries.map((entry) => `<article class="activity-entry"><span class="activity-entry-icon activity-${entry.kind}">${entry.kind === "alert" ? "!" : entry.kind === "user" ? "↗" : entry.kind === "integration" ? "⌘" : "✓"}</span><div><strong>${entry.title}</strong><p>${entry.detail}</p></div><time>${entry.time}</time></article>`).join("")}</div></section>`;
}

function renderIntegrationsView() {
  return `<div class="secondary-heading"><div><h2>Connected integrations</h2><p>Security data sources connected to your workspace</p></div><button class="button button-primary" type="button" data-action="connect-integration"><span>+</span> Add integration</button></div><div class="integration-grid">${integrations.map(([name, description, mark, key]) => `<article class="integration-card"><span class="source-mark source-${key} integration-mark">${mark}</span><div class="integration-copy"><strong>${name}</strong><span>${description}</span></div><span class="integration-status"><i></i> Connected</span><small>Last synced 2 min ago</small><button type="button" class="integration-configure" data-action="configure-integration" data-name="${name}">Configure <span>→</span></button></article>`).join("")}</div>`;
}

function renderSettingsView() {
  const settings = [
    ["alerts", "Critical incident alerts", "Notify the on-call analyst when a critical incident is detected."],
    ["assignment", "Auto-assign incidents", "Route new incidents to the available security analyst."],
    ["digest", "Daily activity digest", "Receive a daily summary of detections and response activity."]
  ];
  return `<section class="secondary-card settings-card"><div class="secondary-card-heading"><div><h2>Notification preferences</h2><p>Choose which updates you want to receive</p></div></div>${settings.map(([key, title, description]) => `<div class="setting-row"><div><strong>${title}</strong><p>${description}</p></div><button type="button" class="setting-toggle${settingStates[key] ? " enabled" : ""}" data-setting="${key}" aria-label="${title}" aria-pressed="${settingStates[key]}"><span></span></button></div>`).join("")}</section><div class="settings-note"><span>i</span> These preferences are stored for this demo session only.</div>`;
}

function iconForSeverity(severity) {
  if (severity === "critical" || severity === "high") {
    return '<svg viewBox="0 0 20 20" aria-hidden="true"><path d="M10 2.8 18 17H2L10 2.8Z"/><path d="M10 7v4.3m0 2.7h.01"/></svg>';
  }
  return '<svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="7"/><path d="M10 9v4m0-7h.01"/></svg>';
}

function renderRow(incident) {
  return `<tr data-incident-id="${incident.id}" tabindex="0" aria-label="${incident.title}, ${severityLabels[incident.severity]} severity, ${statusLabels[incident.status]}">
    <td><div class="incident-name"><span class="incident-indicator indicator-${incident.severity === "critical" ? "red" : incident.severity === "high" ? "orange" : "yellow"}">${iconForSeverity(incident.severity)}</span><span class="incident-title-text"><strong>${incident.title}</strong><small>${incident.id}</small></span></div></td>
    <td><span class="severity-badge severity-${incident.severity}"><i></i>${severityLabels[incident.severity]}</span></td>
    <td><span class="status-badge status-${incident.status}"><i></i>${statusLabels[incident.status]}</span></td>
    <td class="source-cell"><span class="source-mark source-${incident.sourceKey}">${sourceMarks[incident.sourceKey]}</span>${incident.source}</td>
    <td class="time-cell">${incident.detected}</td>
    <td><div class="assignee-cell"><span class="assignee-avatar">${incident.assignee}</span><span class="assignee-name">${incident.assigneeName.split(" ")[0]}</span></div></td>
    <td><button class="row-menu" type="button" aria-label="Open ${incident.id} details">···</button></td>
  </tr>`;
}

function filteredIncidents() {
  const search = searchInput.value.trim().toLowerCase();
  const severity = severityFilter.value;
  return incidents.filter((incident) => {
    const matchesSearch = !search || [incident.title, incident.id, incident.source, incident.asset, incident.assigneeName].some((value) => value.toLowerCase().includes(search));
    const matchesSeverity = severity === "all" || incident.severity === severity;
    const matchesStatus = !openOnly || !["contained", "resolved"].includes(incident.status);
    return matchesSearch && matchesSeverity && matchesStatus;
  });
}

function renderIncidents() {
  const filtered = filteredIncidents();
  tableBody.innerHTML = filtered.map(renderRow).join("");
  $("#empty-state").hidden = filtered.length !== 0;
  $("#table-range").innerHTML = `Showing <strong>${filtered.length}</strong> of <strong>${incidents.length}</strong> incidents`;
  $("#incident-count-pill").textContent = `${String(incidents.filter((item) => item.status !== "resolved").length).padStart(2, "0")} active`;
  $("#nav-incident-count").textContent = incidents.filter((item) => item.status !== "resolved").length;
  updateMetrics();
  if (selectedIncidentId && !filtered.some((item) => item.id === selectedIncidentId)) closeDetails();
}

function updateMetrics() {
  const active = incidents.filter((item) => item.status !== "resolved");
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  active.forEach((item) => counts[item.severity]++);
  $("#metric-active").textContent = String(active.length).padStart(2, "0");
  $("#severity-total").textContent = String(active.length).padStart(2, "0");
  Object.entries(counts).forEach(([severity, count]) => {
    const percentage = active.length ? Math.round((count / active.length) * 100) : 0;
    $(`#severity-${severity}`).innerHTML = `${String(count).padStart(2, "0")} <small>${percentage}%</small>`;
  });
  $(".donut-wrap").setAttribute("aria-label", `Incident severity: ${counts.critical} critical, ${counts.high} high, ${counts.medium} medium, ${counts.low} low`);
  const critical = counts.critical;
  const high = counts.high;
  $(".severity-foot").innerHTML = `<span class="severity-foot-icon">↗</span> <strong>${critical + high} incidents</strong> require immediate attention`;
}

function openDetails(id) {
  const incident = incidents.find((item) => item.id === id);
  if (!incident) return;
  selectedIncidentId = id;
  $("#detail-content").innerHTML = `
    <div class="detail-severity"><span class="severity-badge severity-${incident.severity}"><i></i>${severityLabels[incident.severity]} severity</span><span class="status-badge status-${incident.status}"><i></i>${statusLabels[incident.status]}</span></div>
    <h2 class="detail-title">${incident.title}</h2><div class="detail-id">${incident.id} · Detected ${incident.detected}</div>
    <p class="detail-summary">${incident.description}</p>
    <div class="detail-actions">${incident.status === "open" ? '<button class="button button-primary" data-action="investigate">Start investigation</button>' : ""}${!["contained", "resolved"].includes(incident.status) ? '<button class="button button-secondary" data-action="contain">Mark contained</button>' : ""}${incident.status === "contained" ? '<button class="button button-secondary" data-action="resolve">Resolve incident</button>' : ""}</div>
    <section class="detail-section"><h3>Incident overview</h3><div class="detail-meta"><div><span>Source</span><strong>${incident.source}</strong></div><div><span>Assigned to</span><strong>${incident.assigneeName}</strong></div><div><span>Affected asset</span><strong>${incident.asset}</strong></div><div><span>Source IP</span><strong>${incident.ip}</strong></div></div></section>
    <section class="detail-section"><h3>MITRE ATT&amp;CK</h3><div class="detail-meta"><div><span>Tactic</span><strong>${incident.tactic}</strong></div><div><span>Technique</span><strong><span class="detail-mitre">${incident.technique}</span></strong></div></div></section>
    <section class="detail-section"><h3>Response timeline</h3><div class="detail-timeline">${incident.timeline.map(([title, time]) => `<div class="timeline-item"><i class="timeline-dot"></i><div class="timeline-copy"><strong>${title}</strong><span>${time}</span></div></div>`).join("")}</div></section>
  `;
  detailPanel.classList.add("open");
  detailPanel.setAttribute("aria-hidden", "false");
  document.querySelector(".app-shell").classList.add("detail-open");
  $("#close-detail").focus();
}

function closeDetails() {
  detailPanel.classList.remove("open");
  detailPanel.setAttribute("aria-hidden", "true");
  document.querySelector(".app-shell").classList.remove("detail-open");
  selectedIncidentId = null;
}

function showToast(message) {
  const region = $("#toast-region");
  region.innerHTML = `<div class="toast"><span class="toast-icon">✓</span>${message}</div>`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    const toast = $(".toast", region);
    if (toast) {
      toast.classList.add("toast-out");
      setTimeout(() => region.replaceChildren(), 220);
    }
  }, 3000);
}

function updateSimulationView() {
  if (currentView === "simulation") secondaryPage.innerHTML = renderSimulationView();
}

function resetSimulation() {
  simulationRunToken++;
  simulationState = "ready";
  simulationEvents = [];
  simulationIncidentId = null;
  updateSimulationView();
}

function runSimulation() {
  if (simulationState === "running") return;
  simulationRunToken++;
  const runToken = simulationRunToken;
  simulationState = "running";
  simulationEvents = [];
  simulationIncidentId = null;
  const startedAt = Date.now();
  updateSimulationView();

  function addEvent(index) {
    if (runToken !== simulationRunToken) return;
    const stage = simulationStages[index];
    const timestamp = new Date(startedAt + index * 700).toLocaleTimeString("en-US", {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit"
    });
    simulationEvents.push({ ...stage, time: timestamp });

    if (index === simulationStages.length - 1) {
      const id = `INC-2025-${String(simulationIncidentCounter++).padStart(4, "0")}`;
      const incident = {
        id,
        title: "Correlated endpoint activity on WKSTN-042",
        severity: "high",
        status: "open",
        source: "Sentinel SIEM",
        sourceKey: "siem",
        detected: "Just now",
        assignee: "MB",
        assigneeName: "Markus Brown",
        description: "Synthetic exercise: a simulated endpoint anomaly and rare DNS query matched the demo correlation rule CORR-021. No process was executed and no network traffic was sent.",
        asset: "WKSTN-042",
        ip: "10.24.18.92",
        tactic: "Execution",
        technique: "T1059 · Command and Scripting Interpreter",
        timeline: [
          ["Correlation rule matched", `Today, ${timestamp}`],
          ["Incident created", `Today, ${timestamp}`]
        ]
      };
      incidents.unshift(incident);
      simulationIncidentId = id;
      simulationState = "complete";
      activityEntries.unshift({
        title: "Simulation incident created",
        detail: `${id} · CORR-021 correlation rule`,
        time: "Just now",
        kind: "alert"
      });
      renderIncidents();
      showToast(`${id} created from synthetic SIEM events.`);
    }

    updateSimulationView();
    if (simulationState === "running") setTimeout(() => addEvent(index + 1), 700);
  }

  addEvent(0);
}

function updateIncidentStatus(action) {
  const incident = incidents.find((item) => item.id === selectedIncidentId);
  if (!incident) return;
  const nextStatus = { investigate: "investigating", contain: "contained", resolve: "resolved" }[action];
  if (!nextStatus) return;
  incident.status = nextStatus;
  const messages = { investigate: "Investigation started", contain: "Incident marked as contained", resolve: "Incident resolved" };
  const time = new Date().toLocaleTimeString("en-US", { hour: "numeric", minute: "2-digit", second: "2-digit" });
  incident.timeline.push([messages[action], `Today, ${time}`]);
  renderIncidents();
  openDetails(incident.id);
  activityEntries.unshift({
    title: messages[action],
    detail: `${incident.id} · ${incident.title}`,
    time: "Just now",
    kind: action === "contain" || action === "resolve" ? "contain" : "user"
  });
  if (currentView === "activity") secondaryPage.innerHTML = viewDefinitions.activity.content();
  if (currentView === "simulation") updateSimulationView();
  showToast(`${incident.id} — ${messages[action]}`);
}

function navigateToView(view, updateHistory = true) {
  const definition = viewDefinitions[view] || viewDefinitions.overview;
  currentView = viewDefinitions[view] ? view : "overview";
  if (detailPanel.classList.contains("open")) closeDetails();
  $("#page-title").textContent = definition.title;
  $("#page-subtitle").textContent = definition.subtitle;
  dashboardSections.forEach((section) => {
    section.hidden = !definition.sections.includes(section.dataset.dashboardSection);
  });
  secondaryPage.hidden = !definition.content;
  secondaryPage.innerHTML = definition.content ? definition.content() : "";
  document.querySelectorAll(".nav-link[data-view]").forEach((link) => {
    const active = link.dataset.view === currentView;
    link.classList.toggle("active", active);
    if (active) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
  document.title = `${definition.title.replace("Good morning, Markus", "Overview")} — Sentinel SOC`;
  if (updateHistory && location.hash !== `#${currentView}`) {
    history.pushState({ view: currentView }, "", `#${currentView}`);
  }
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function setDateLabel() {
  const formatted = new Intl.DateTimeFormat("en-US", { weekday: "short", month: "short", day: "numeric", year: "numeric" }).format(new Date());
  $("#today-label").textContent = formatted.toUpperCase();
}

searchInput.addEventListener("input", renderIncidents);
severityFilter.addEventListener("change", renderIncidents);
statusFilterButton.addEventListener("click", () => {
  openOnly = !openOnly;
  statusFilterButton.setAttribute("aria-pressed", String(openOnly));
  statusFilterButton.querySelector("span").textContent = openOnly ? "Open only" : "Open incidents";
  renderIncidents();
});
tableBody.addEventListener("click", (event) => {
  const row = event.target.closest("tr[data-incident-id]");
  if (row) openDetails(row.dataset.incidentId);
});
tableBody.addEventListener("keydown", (event) => {
  const row = event.target.closest("tr[data-incident-id]");
  if (row && (event.key === "Enter" || event.key === " ")) {
    event.preventDefault();
    openDetails(row.dataset.incidentId);
  }
});
$("#detail-content").addEventListener("click", (event) => {
  const action = event.target.closest("[data-action]")?.dataset.action;
  if (action) updateIncidentStatus(action);
});
$("#close-detail").addEventListener("click", closeDetails);
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && detailPanel.classList.contains("open")) closeDetails();
});
document.querySelector(".sidebar").addEventListener("click", (event) => {
  const link = event.target.closest("a[data-view]");
  if (!link) return;
  event.preventDefault();
  navigateToView(link.dataset.view);
});
window.addEventListener("popstate", () => navigateToView(location.hash.slice(1), false));
window.addEventListener("hashchange", () => navigateToView(location.hash.slice(1), false));
secondaryPage.addEventListener("click", (event) => {
  const setting = event.target.closest("[data-setting]");
  if (setting) {
    const key = setting.dataset.setting;
    settingStates[key] = !settingStates[key];
    secondaryPage.innerHTML = viewDefinitions.settings.content();
    showToast(`${setting.getAttribute("aria-label")} ${settingStates[key] ? "enabled" : "disabled"}.`);
    return;
  }
  const action = event.target.closest("[data-action]");
  if (action?.dataset.action === "run-simulation") {
    runSimulation();
  } else if (action?.dataset.action === "reset-simulation") {
    resetSimulation();
  } else if (action?.dataset.action === "open-sim-incident") {
    openDetails(action.dataset.incidentId);
  } else if (action?.dataset.action === "connect-integration") {
    showToast("Integration setup is ready to connect to your provider.");
  } else if (action?.dataset.action === "configure-integration") {
    showToast(`${action.dataset.name} settings are ready to connect to your provider.`);
  }
});
$("#new-incident-button").addEventListener("click", () => showToast("Incident creation is ready to connect to your case management API."));
$("#export-button").addEventListener("click", () => {
  const headers = ["ID", "Title", "Severity", "Status", "Source", "Detected", "Assignee"];
  const rows = incidents.map((incident) => [incident.id, incident.title, incident.severity, incident.status, incident.source, incident.detected, incident.assigneeName]);
  const csv = [headers, ...rows].map((row) => row.map((field) => `"${String(field).replaceAll('"', '""')}"`).join(",")).join("\n");
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
  link.download = "sentinel-incident-report.csv";
  link.click();
  URL.revokeObjectURL(link.href);
  showToast("Incident report exported as CSV.");
});
$("#notifications-button").addEventListener("click", () => showToast("You’re all caught up on security notifications."));
$("#help-button").addEventListener("click", () => showToast("Help center is ready to connect to your support docs."));
$(".segmented-control").addEventListener("click", (event) => {
  const button = event.target.closest("[data-range]");
  if (!button) return;
  const activeButton = $(".range-button.active");
  activeButton?.classList.remove("active");
  activeButton?.setAttribute("aria-pressed", "false");
  button.classList.add("active");
  button.setAttribute("aria-pressed", "true");
  const ranges = {
    "24h": { total: "1,429", labels: ["12 AM", "2 AM", "4 AM", "6 AM", "8 AM", "10 AM", "12 PM", "2 PM"] },
    "7d": { total: "8,641", labels: ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun", ""] },
    "30d": { total: "32,908", labels: ["Nov 20", "Nov 24", "Nov 28", "Dec 2", "Dec 6", "Dec 10", "Dec 14", "Dec 18"] }
  };
  const range = ranges[button.dataset.range];
  $("#detections-total").textContent = range.total;
  $("#chart-x-labels").innerHTML = range.labels.map((label) => `<span>${label}</span>`).join("");
});
$(".pagination").addEventListener("click", (event) => {
  const page = event.target.closest("button:not(:disabled)");
  if (!page || page.classList.contains("page-current")) return;
  $(".pagination .page-current")?.classList.remove("page-current");
  if (/^\d+$/.test(page.textContent.trim())) page.classList.add("page-current");
  showToast(`Page ${page.textContent.trim()} is ready when connected to your incident API.`);
});

setDateLabel();
renderIncidents();
navigateToView(location.hash.slice(1) || "overview", false);
