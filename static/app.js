"use strict";

const $ = id => document.getElementById(id);
const pages = {
  inbox: ["Threat inbox", "Review public reports, extracted mentions, and credibility evidence."],
  campaigns: ["Campaign candidates", "Inspect possible links between public reports."],
  exposure: ["Cross-asset exposure", "Use a public report and your asset inventory to prioritize follow-up."],
  sources: ["Collection sources", "Track retrieval results from each configured public feed."],
};
let data;
let active;
let refreshedRun;
let requestNumber = 0;

function node(tag, value, className) {
  const element = document.createElement(tag);
  if (value !== undefined) element.textContent = value;
  if (className) element.className = className;
  return element;
}

function human(value) {
  return String(value).replaceAll("_", " ");
}

function title(report) {
  const text = report.original_text.split(/\.\s/)[0];
  return text.length > 140 ? text.slice(0, 139) + "…" : text;
}

function pill(value, accent = false) {
  return node("span", value, accent ? "pill accent" : "pill");
}

async function api(path, options) {
  const response = await fetch(path, options);
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || "A collection run is already in progress.");
  return result;
}

function message(text) {
  $("notice").textContent = text;
  $("notice").hidden = !text;
}

function openPage(name) {
  document.querySelectorAll(".page").forEach(section => section.hidden = section.id !== name);
  document.querySelectorAll("[data-page]").forEach(button => {
    if (button.dataset.page === name) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  });
  [$("title").textContent, $("intro").textContent] = pages[name];
}

function metrics() {
  const reports = data.reports;
  const cells = [
    [reports.length, "Public reports"],
    [new Set(reports.map(row => row.source_platform + "/" + row.source_name)).size, "Report sources"],
    [data.candidate_campaigns.length, "Campaign candidates"],
    [data.inventory.assets.length, "Demo assets"],
  ];
  $("metrics").replaceChildren(...cells.map(([number, label]) => {
    const card = node("div", undefined, "metric");
    card.append(node("strong", number), node("span", label));
    return card;
  }));
}

function safeSource(report) {
  try {
    const url = new URL(report.source_url);
    if (url.protocol === "https:" || url.protocol === "http:") {
      const link = node("a", "Open public source ↗");
      link.href = url.href;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      return link;
    }
  } catch {
    // Some feeds omit a source URL.
  }
  return node("span", "Source link unavailable", "muted");
}

function renderDetail(report) {
  const detail = $("detail");
  if (!report) {
    detail.replaceChildren(node("p", "No reports match your search."));
    return;
  }
  const mentions = node("div", undefined, "block");
  mentions.append(node("h3", "Extracted mentions"));
  const entities = new Set(report.entities.map(item => `${human(item.entity_type)} · ${item.value}`));
  mentions.append(...[...entities].map(value => pill(value)));
  if (!entities.size) mentions.append(node("p", "No configured indicators were found."));
  const credibility = node("div", undefined, "block");
  credibility.append(node("h3", "Credibility review"), pill(human(report.credibility_status), true));
  const evidence = data.evidence.filter(item => item.report_id === report.record_id);
  credibility.append(...evidence.map(item => node("p", `${item.origin} · ${item.finding} · ${item.note}`, "meta")));
  if (!evidence.length) credibility.append(node("p", "No analyst-reviewed evidence supplied.", "meta"));
  const canRank = Boolean(data.eligible_assets[report.record_id]);
  const exposure = node(canRank ? "button" : "p",
    canRank ? "Use as exposure trigger →" : "No actionable software or CVE match in the current asset inventory.");
  exposure.addEventListener("click", () => {
    requestNumber += 1;
    $("trigger").value = report.record_id;
    renderAssetOptions();
    $("ranking").textContent = "Choose a matching asset and rank exposure.";
    openPage("exposure");
  });
  detail.replaceChildren(pill(human(report.category), true), node("h2", title(report)),
    node("p", `${human(report.source_name)} · ${report.published_at?.slice(0, 10) || "Date unavailable"} · ${report.language}`, "meta"),
    node("p", report.model_name === "DziriBERT" ? "DziriBERT · Model score " + Math.round(report.classification_confidence * 100) + "%" : "Bot lexicon · Rule-based category", "meta"),
    ...(report.duplicate_of ? [node("p", "Repost of " + report.duplicate_of, "meta")] : []),
    node("p", report.original_text, "block excerpt"), safeSource(report), mentions, credibility,
    node("div", undefined, "block"));
  detail.lastChild.append(exposure);
}

function renderReports() {
  const term = $("find").value.trim().toLowerCase();
  const matches = data.reports.filter(report =>
    [report.original_text, human(report.source_name), human(report.category), report.record_id]
      .some(value => value.toLowerCase().includes(term)));
  $("matches").textContent = `${matches.length} of ${data.reports.length} public reports`;
  if (!matches.some(report => report.record_id === active)) active = matches[0]?.record_id;
  const rows = matches.map(report => {
    const button = node("button", undefined, "report-row");
    button.setAttribute("aria-pressed", String(report.record_id === active));
    button.append(node("strong", title(report)), pill(human(report.category)),
      node("small", `${human(report.source_name)} · ${report.published_at?.slice(0, 10) || "Undated"}`));
    button.addEventListener("click", () => {
      active = report.record_id;
      $("reports").querySelector('[aria-pressed="true"]')?.setAttribute("aria-pressed", "false");
      button.setAttribute("aria-pressed", "true");
      renderDetail(report);
    });
    return button;
  });
  $("reports").replaceChildren(...rows);
  renderDetail(matches.find(report => report.record_id === active));
}

function table(headers, rows) {
  const result = node("table");
  const heading = result.createTHead().insertRow();
  headers.forEach(header => {
    const th = node("th", header);
    th.scope = "col";
    heading.append(th);
  });
  const body = result.createTBody();
  rows.forEach(row => {
    const tr = body.insertRow();
    row.forEach(value => {
      const cell = tr.insertCell();
      if (value instanceof Node) cell.append(value);
      else cell.textContent = value;
    });
  });
  return result;
}

function reportButtons(ids) {
  const reports = node("div");
  ids.forEach(id => {
    const button = node("button", id);
    button.addEventListener("click", () => {
      $("find").value = id;
      active = id;
      renderReports();
      openPage("inbox");
    });
    reports.append(button);
  });
  return reports;
}

function renderCampaigns() {
  const campaigns = data.candidate_campaigns;
  const incidents = data.related_incidents;
  $("incident-results").replaceChildren(incidents.length
    ? table(["Signal", "Evidence", "Linked reports"], incidents.map(item =>
        [item.reason, item.value, reportButtons(item.report_ids)]))
    : node("p", "No related incident coverage found in the current reports."));
  const rows = campaigns.map(c =>
    [c.shared_domain, human(c.category), c.supporting_pairs.length, reportButtons(c.report_ids)]);
  $("campaign-results").replaceChildren(rows.length
    ? table(["Shared domain", "Category", "Supporting pairs", "Reports"], rows)
    : node("p", "The collected reports contain no matches under the current campaign rules."));
}

function options(id, values) {
  const select = $(id);
  const previous = select.value;
  select.replaceChildren(...values.map(([value, label]) => new Option(label, value)));
  if (values.some(([value]) => value === previous)) select.value = previous;
}

function renderAssetOptions() {
  const eligible = data.eligible_assets[$("trigger").value] || [];
  options("asset", data.inventory.assets.filter(asset => eligible.includes(asset.id))
    .map(asset => [asset.id, asset.name]));
  $("rank-form").querySelector("button").disabled = !eligible.length;
}

function renderInventory() {
  const inventory = data.inventory;
  $("inventory-note").textContent = inventory.provenance;
  const matches = data.reports.filter(report => data.eligible_assets[report.record_id]);
  options("trigger", [["", "Select an inventory-matched report"],
    ...matches.map(report => [report.record_id, title(report)])]);
  renderAssetOptions();
  $("scenario").disabled = !data.eligible_assets[inventory.scenario_report]?.includes(inventory.scenario_asset);
  $("inventory").replaceChildren(table(["Asset", "Technologies", "Dependencies", "Documented CVEs"],
    inventory.assets.map(asset => [asset.name, asset.technologies.join(", "),
      asset.dependencies.join(", ") || "—", asset.cves.join(", ") || "—"])));
}

function renderSources() {
  const collection = data.collection;
  const counts = new Map();
  data.reports.forEach(report => {
    const key = [report.source_platform, report.source_name].join(" / ");
    counts.set(key, (counts.get(key) || 0) + 1);
  });
  $("source-inventory").replaceChildren(node("h3", "Reports currently in the inbox"),
    table(["Source", "Saved reports"], [...counts.entries()].sort()));
  $("source-results").replaceChildren(collection.sources.length
    ? table(["Feed", "Status", "Received", "New reports"], collection.sources.map(source => [
      human(source.source), source.error || "Retrieved", source.received, source.added]))
    : node("p", collection.offline ? "Offline mode is active." : "No live retrieval attempted in this session."));
  if (collection.error) $("source-results").append(node("p", collection.error));
  $("collect").disabled = collection.busy;
  $("collect").textContent = collection.offline ? "Refresh saved reports" : "Collect now";
  $("run-note").textContent = collection.busy ? "Refreshing reports…" :
    collection.offline ? "Offline · saved records" :
    collection.finished_at ? `${collection.sources.filter(source => !source.error).length} of ${collection.sources.length} feeds retrieved`
    : "Saved public snapshot";
}

async function refresh() {
  data = await api("/api/dashboard");
  if (data.run_id !== refreshedRun) {
    metrics();
    renderReports();
    renderCampaigns();
    renderInventory();
    refreshedRun = data.run_id;
  }
  renderSources();
}

async function runRanking() {
  const request = ++requestNumber;
  const params = new URLSearchParams({report: $("trigger").value, asset: $("asset").value});
  $("ranking").textContent = "Calculating relative exposure…";
  try {
    const {ranking} = await api(`/api/exposure?${params}`);
    if (request !== requestNumber) return;
    const rows = ranking.map((row, index) => [index + 1, row.asset,
      node("span", row.score.toFixed(1), "score"), row.tier,
      row.shared_components.join(", ") || "—", row.documented_cves.join(", ") || "—",
      row.shared_dependencies.join(", ") || (row.dependency_hops ? `${row.dependency_hops} hops` : "—")]);
    $("ranking").replaceChildren(rows.length
      ? table(["Rank", "Asset", "Index", "Priority", "Mentioned software", "Documented CVEs", "Dependency"], rows)
      : node("p", "No related assets were found in this inventory."));
  } catch (error) {
    if (request === requestNumber) $("ranking").textContent = error.message;
  }
}

document.querySelectorAll("[data-page]").forEach(button =>
  button.addEventListener("click", () => openPage(button.dataset.page)));
$("find").addEventListener("input", () => data && renderReports());
$("rank-form").addEventListener("submit", event => {
  event.preventDefault();
  runRanking();
});
["trigger", "asset"].forEach(id => $(id).addEventListener("change", () => {
  requestNumber += 1;
  if (id === "trigger") renderAssetOptions();
  $("ranking").textContent = "Rank exposure to assess the selected inputs.";
}));
$("scenario").addEventListener("click", () => {
  if (!data) return;
  $("trigger").value = data.inventory.scenario_report;
  renderAssetOptions();
  $("asset").value = data.inventory.scenario_asset;
  runRanking();
});
$("collect").addEventListener("click", async () => {
  $("collect").disabled = true;
  try {
    await api("/api/collect", {method: "POST", headers: {"X-ThreatPulse": "demo"}});
    await refresh();
  } catch (error) {
    message(error.message);
    $("collect").disabled = false;
  }
});
async function poll() {
  try {
    await refresh();
    if (!$("notice").hidden) message("");
  } catch (error) {
    message(error.message);
  } finally {
    setTimeout(poll, 2500);
  }
}
poll();
