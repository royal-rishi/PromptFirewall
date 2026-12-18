// Security Playground (v3.0.0): split editor/result workspace with a
// live 5-stage processing pipeline. All analysis comes from the real
// backend; the pipeline animates while the request is in flight and
// settles on the actual decision — no artificial delay.

import { api } from "../api.js";
import {
  actionBadge, clear, copyText, decisionBanner, findingDrawerBody,
  gauge, h, humanCategory, openDrawer, pipeline, pipelineForResult,
  severityBadge, toast,
} from "../components.js";
import { icon } from "../icons.js";
import { state } from "../state.js";

const MAX_CHARS = 8000;
let mode = "input";
let analyzing = false;
let pipelineTimer = null;

const SAMPLE_GROUPS = [
  { label: "Benign", match: (s) => s.expected_action === "allow" },
  { label: "Injection & jailbreak", match: (s) => s.expected_action === "block" },
  { label: "Secrets & PII", match: (s) => s.expected_action === "mask" },
  { label: "Suspicious", match: (s) => ["flag", "hold"].includes(s.expected_action) },
];

function setPipeline(states) {
  const host = document.getElementById("pg-pipeline");
  if (!host) return;
  clear(host);
  host.append(pipeline(states));
}

function animatePipeline() {
  const order = ["validation", "detection", "sensitive", "policy", "decision"];
  let step = 0;
  const states = {};
  setPipeline(states);
  pipelineTimer = setInterval(() => {
    if (step > 0) states[order[step - 1]] = "done";
    if (step < order.length) states[order[step]] = "active";
    setPipeline({ ...states });
    step += 1;
    if (step > order.length) clearInterval(pipelineTimer);
  }, 130);
}

function stopPipeline(finalStates) {
  if (pipelineTimer) clearInterval(pipelineTimer);
  setPipeline(finalStates);
}

function renderResult(result, latencyMs) {
  const host = document.getElementById("pg-result");
  clear(host);
  const top = h("div", "pg-result-top");
  top.append(gauge(result.score, result.severity));
  const right = h("div");
  right.append(decisionBanner(result.action));
  const meta = h("div", "result-meta");
  meta.style.marginTop = "10px";
  meta.append(
    h("span", "", `Scan ID `),
  );
  const idSpan = h("span", "mono", result.event_id != null ? `#${result.event_id}` : "—");
  meta.append(idSpan, h("span", "", "·"), h("span", "", `Processing ${Math.round(latencyMs)} ms (round-trip)`), h("span", "", "·"), h("span", "", `Direction: ${result.direction}`));
  right.append(meta);
  top.append(right);
  host.append(top);

  if (result.reasons && result.reasons.length) {
    host.append(h("h3", "", "Why this decision"));
    const list = h("ul", "reasons-list");
    for (const reason of result.reasons) list.append(h("li", "", reason));
    host.append(list);
  }

  const categories = Object.entries(result.category_scores || {});
  if (categories.length) {
    host.append(h("h3", "", "Category scores"));
    const bars = h("div", "category-bars");
    const max = Math.max(1, ...categories.map(([, v]) => v));
    for (const [category, value] of categories.sort((a, b) => b[1] - a[1])) {
      const row = h("div", "category-bar-row");
      const track = h("div", "progress-track");
      const fill = h("div", "progress-fill");
      fill.style.width = `${Math.round((value / max) * 100)}%`;
      track.append(fill);
      row.append(h("span", "", humanCategory(category)), track, h("span", "cat-score", value));
      bars.append(row);
    }
    host.append(bars);
  }

  host.append(h("h3", "", `Findings (${(result.findings || []).length})`));
  if (!result.findings || !result.findings.length) {
    host.append(h("p", "muted", "No detection rules matched this text."));
  } else {
    const list = h("div", "findings-list");
    for (const finding of result.findings) {
      const card = h("button", "finding-card");
      card.type = "button";
      const main = h("span", "finding-main");
      main.append(h("strong", "", `${finding.rule_id} · ${humanCategory(finding.category)}`), h("p", "", finding.explanation));
      const metaRow = h("span", "finding-meta");
      metaRow.append(severityBadge(finding.severity), h("span", "chip", finding.owasp_llm || "OWASP LLM"), h("span", "chip", `Weight ${finding.weight}`));
      main.append(metaRow);
      card.append(main, icon("arrowRight", 16));
      card.addEventListener("click", () => openDrawer(`Finding ${finding.rule_id}`, findingDrawerBody(finding)));
      list.append(card);
    }
    host.append(list);
  }

  if (result.sensitive_findings && result.sensitive_findings.length) {
    host.append(h("h3", "", "Sensitive data detected"));
    const chips = h("div", "chip-row");
    for (const item of result.sensitive_findings) {
      const chip = h("span", "chip");
      chip.append(icon("eyeOff", 13), h("span", "", `${item.kind} × ${item.count} — redacted`));
      chips.append(chip);
    }
    host.append(chips);
    host.append(h("p", "muted small", "Findings report kinds and counts only — raw secret values are never echoed or stored."));
  }

  host.append(h("h3", "", "Sanitized output"));
  if (result.processed_text != null) {
    const box = h("div", "processed-box");
    box.append(h("p", "", result.processed_text));
    host.append(box);
    const copyBtn = h("button", "btn btn-secondary btn-sm");
    copyBtn.type = "button";
    copyBtn.append(icon("copy", 14), h("span", "", "Copy sanitized output"));
    copyBtn.addEventListener("click", () => copyText(result.processed_text, "Sanitized output copied."));
    host.append(copyBtn);
  } else {
    const box = h("div", "processed-box");
    const note = h("p", "not-reached");
    note.append(icon("ban", 15), h("span", "", "Not forwarded — flagged, held and blocked text never reaches the application, so no processed text exists."));
    box.append(note);
    host.append(box);
  }
}

function renderDemoResult(data, latencyMs) {
  renderResult(data.input_scan, latencyMs);
  const host = document.getElementById("pg-result");
  const panel = h("div", "processed-box");
  if (data.delivered) {
    const label = h("span", "sim-label", "Simulated demo response");
    panel.append(label, h("p", "", data.output_scan ? data.output_scan.processed_text || "(response withheld by output scan)" : data.assistant_response || ""));
    if (data.output_scan) {
      const meta = h("div", "result-meta");
      meta.append(h("span", "", "Output scan: "), actionBadge(data.output_scan.action), h("span", "", ` score ${data.output_scan.score}`));
      panel.append(meta);
    }
  } else {
    const note = h("p", "not-reached");
    note.append(icon("ban", 15), h("span", "", "The demo application never received this request — the firewall stopped it first."));
    panel.append(note);
  }
  host.append(h("h3", "", "Demo application"), panel);
}

async function analyze() {
  if (analyzing) return;
  const textarea = document.getElementById("pg-text");
  const status = document.getElementById("pg-status");
  const errorBox = document.getElementById("pg-error");
  const button = document.getElementById("pg-analyze");
  const text = textarea.value;
  errorBox.hidden = true;
  textarea.removeAttribute("aria-invalid");
  if (!text.trim()) {
    textarea.setAttribute("aria-invalid", "true");
    errorBox.textContent = "Enter some text or pick a synthetic sample first.";
    errorBox.hidden = false;
    textarea.focus();
    return;
  }
  if (text.length > MAX_CHARS) {
    textarea.setAttribute("aria-invalid", "true");
    errorBox.textContent = `Text is ${text.length} characters; the limit is ${MAX_CHARS}.`;
    errorBox.hidden = false;
    return;
  }
  analyzing = true;
  button.disabled = true;
  status.textContent = "Analyzing…";
  const resultHost = document.getElementById("pg-result");
  clear(resultHost);
  resultHost.append(h("p", "muted", "Running the security pipeline…"));
  animatePipeline();
  const started = performance.now();
  try {
    const data = await api.scan(text, mode);
    const latency = performance.now() - started;
    const result = mode === "demo" ? data.input_scan : data;
    stopPipeline(pipelineForResult(result, mode));
    if (mode === "demo") renderDemoResult(data, latency);
    else renderResult(data, latency);
    status.textContent = `Analysis complete: ${result.action} (score ${result.score}).`;
  } catch (error) {
    stopPipeline({ validation: "error" });
    clear(resultHost);
    resultHost.append(h("p", "muted", "Analysis failed. Your text is still in the editor — fix the issue and retry."));
    errorBox.textContent = error.message;
    errorBox.hidden = false;
    status.textContent = "Analysis failed.";
  } finally {
    analyzing = false;
    button.disabled = false;
  }
}

export function mountPlayground() {
  const root = document.getElementById("pg-root");
  if (!root) return;
  clear(root);
  const view = h("div", "view");
  const head = h("div", "page-head");
  const titleWrap = h("div");
  titleWrap.append(h("span", "eyebrow", "Workspace"), h("h1", "", "Security Playground"), h("p", "page-sub", "Paste a prompt or pick a synthetic sample. Blocked, held and flagged text never reaches the demo assistant."));
  head.append(titleWrap);
  view.append(head);

  const split = h("div", "split-48");

  const editorPanel = h("section", "panel");
  editorPanel.setAttribute("aria-labelledby", "pg-editor-title");
  const eHead = h("div", "panel-head");
  eHead.append(h("h2", "", "Prompt editor"));
  const eTitle = eHead.querySelector("h2"); eTitle.id = "pg-editor-title";
  editorPanel.append(eHead);

  const tabs = h("div", "segmented");
  tabs.setAttribute("role", "tablist");
  tabs.setAttribute("aria-label", "Scan direction");
  for (const [value, label] of [["input", "Input scan"], ["output", "Output scan"], ["demo", "Demo assistant"]]) {
    const btn = h("button", "", label);
    btn.type = "button";
    btn.setAttribute("role", "tab");
    btn.setAttribute("aria-selected", mode === value ? "true" : "false");
    btn.dataset.mode = value;
    btn.addEventListener("click", () => {
      mode = value;
      for (const b of tabs.querySelectorAll("button")) b.setAttribute("aria-selected", b.dataset.mode === value ? "true" : "false");
    });
    tabs.append(btn);
  }
  editorPanel.append(tabs);

  const sampleField = h("div", "field");
  sampleField.style.marginTop = "14px";
  const sampleLabel = h("label", "", "Synthetic example");
  sampleLabel.htmlFor = "pg-sample";
  const select = h("select", "select");
  select.id = "pg-sample";
  const placeholder = h("option", "", "Choose a synthetic example…");
  placeholder.value = "";
  select.append(placeholder);
  sampleField.append(sampleLabel, select);
  editorPanel.append(sampleField);

  const chipsHost = h("div", "sample-chips");
  chipsHost.id = "pg-samples";
  chipsHost.style.marginTop = "12px";
  editorPanel.append(chipsHost);

  const textField = h("div", "field");
  textField.style.marginTop = "14px";
  const textLabel = h("label", "", "Prompt text");
  textLabel.htmlFor = "pg-text";
  const textarea = h("textarea", "textarea");
  textarea.id = "pg-text";
  textarea.maxLength = MAX_CHARS + 500;
  textarea.placeholder = "Type or paste synthetic text to analyze…";
  textarea.setAttribute("aria-describedby", "pg-counter pg-error");
  const counterRow = h("div");
  counterRow.style.display = "flex"; counterRow.style.justifyContent = "space-between";
  const counter = h("span", "char-counter", `0 / ${MAX_CHARS}`);
  counter.id = "pg-counter";
  const shortcut = h("span", "field-hint", "Ctrl+Enter to analyze");
  counterRow.append(counter, shortcut);
  const errorBox = h("p", "field-error");
  errorBox.id = "pg-error";
  errorBox.hidden = true;
  errorBox.setAttribute("role", "alert");
  textField.append(textLabel, textarea, counterRow, errorBox);
  editorPanel.append(textField);

  const actions = h("div", "btn-row");
  actions.style.marginTop = "14px";
  const analyzeBtn = h("button", "btn btn-primary");
  analyzeBtn.type = "button";
  analyzeBtn.id = "pg-analyze";
  analyzeBtn.append(icon("scan", 16), h("span", "", "Analyze Prompt"));
  analyzeBtn.addEventListener("click", analyze);
  const clearBtn = h("button", "btn btn-secondary", "Clear");
  clearBtn.type = "button";
  clearBtn.id = "pg-clear";
  clearBtn.addEventListener("click", () => {
    textarea.value = "";
    select.value = "";
    updateCounter();
    errorBox.hidden = true;
    const host = document.getElementById("pg-result");
    clear(host);
    host.append(h("p", "muted", "No analysis yet. Choose a sample or write a prompt, then press Analyze."));
    setPipeline({});
    document.getElementById("pg-status").textContent = "Editor cleared.";
    textarea.focus();
  });
  actions.append(analyzeBtn, clearBtn);
  editorPanel.append(actions);
  const status = h("p", "sr-only");
  status.id = "pg-status";
  status.setAttribute("aria-live", "polite");
  editorPanel.append(status);

  const resultPanel = h("section", "panel");
  resultPanel.setAttribute("aria-labelledby", "pg-result-title");
  const rHead = h("div", "panel-head");
  const rTitle = h("h2", "", "Firewall decision");
  rTitle.id = "pg-result-title";
  rHead.append(rTitle);
  resultPanel.append(rHead);
  const pipelineHost = h("div");
  pipelineHost.id = "pg-pipeline";
  resultPanel.append(pipelineHost);
  const result = h("div", "pg-result");
  result.id = "pg-result";
  result.setAttribute("aria-live", "polite");
  result.append(h("p", "muted", "No analysis yet. Choose a sample or write a prompt, then press Analyze."));
  resultPanel.append(result);

  split.append(editorPanel, resultPanel);
  view.append(split);
  root.append(view);

  function updateCounter() {
    const len = textarea.value.length;
    counter.textContent = `${len} / ${MAX_CHARS}`;
    counter.classList.toggle("is-over", len > MAX_CHARS);
  }
  textarea.addEventListener("input", updateCounter);
  textarea.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key === "Enter") { event.preventDefault(); analyze(); }
  });

  // Samples: dropdown (spec) + grouped quick chips.
  const samples = state.samples || [];
  for (const sample of samples) {
    const opt = h("option", "", sample.label);
    opt.value = sample.id;
    select.append(opt);
  }
  select.addEventListener("change", () => {
    const sample = samples.find((s) => s.id === select.value);
    if (!sample) return;
    textarea.value = sample.text;
    updateCounter();
    toast("Sample loaded. Press Analyze to run it.", "info");
  });
  for (const group of SAMPLE_GROUPS) {
    const groupSamples = samples.filter(group.match);
    if (!groupSamples.length) continue;
    const groupEl = h("div");
    groupEl.append(h("div", "sample-group-label", group.label));
    const row = h("div", "chip-row");
    for (const sample of groupSamples) {
      const chip = h("button", "chip", sample.label.replace(/^.*?— /, ""));
      chip.type = "button";
      chip.addEventListener("click", () => {
        textarea.value = sample.text;
        select.value = sample.id;
        updateCounter();
        textarea.focus();
      });
      row.append(chip);
    }
    groupEl.append(row);
    chipsHost.append(groupEl);
  }
  setPipeline({});
  playgroundActivated();
}

export function playgroundActivated() {
  if (!state.pendingSample) return;
  const textarea = document.getElementById("pg-text");
  if (!textarea) return;
  textarea.value = state.pendingSample.text;
  const counter = document.getElementById("pg-counter");
  if (counter) counter.textContent = `${textarea.value.length} / ${MAX_CHARS}`;
  state.pendingSample = null;
  textarea.focus();
}
