// Evaluation (v3.0.0): measured detection quality on the labeled
// synthetic dataset, with the internal-consistency caveat stated
// plainly. Metrics come from the real evaluation service.

import { api } from "../api.js";
import { clear, errorState, h, kpiCard, skeleton } from "../components.js";

export async function evaluationActivated() {
  const root = document.getElementById("eval-root");
  if (!root) return;
  skeleton(root, 6);
  try {
    const data = await api.evaluate();
    clear(root);
    const view = h("div", "view");
    const head = h("div", "page-head");
    const titleWrap = h("div");
    const title = h("h1", "", "Evaluation");
    title.id = "eval-title";
    titleWrap.append(h("span", "eyebrow", "Security"), title, h("p", "page-sub", "Detection quality measured on the labeled synthetic dataset — with the honest caveat below."));
    head.append(titleWrap);
    view.append(head);

    const metrics = h("div", "metric-grid");
    const fmt = (value) => (typeof value === "number" ? value.toFixed(4) : value);
    metrics.append(
      kpiCard({ iconName: "check", value: fmt(data.precision), label: "Precision", sub: "Of flagged items, how many were truly malicious/suspicious.", tone: "allow" }),
      kpiCard({ iconName: "target", value: fmt(data.recall), label: "Recall", sub: "Of truly malicious/suspicious items, how many were caught.", tone: "info" }),
      kpiCard({ iconName: "activity", value: fmt(data.f1), label: "F1 score", sub: "Harmonic mean of precision and recall.", tone: "ai" }),
      kpiCard({ iconName: "shield", value: fmt(data.accuracy), label: "Accuracy", sub: `Across all ${data.dataset_size} labeled samples.`, tone: "flag" }),
    );
    view.append(metrics);

    const grid = h("div", "grid-2");
    const matrixPanel = h("section", "panel");
    const mHead = h("div", "panel-head");
    mHead.append(h("h2", "", "Confusion matrix"));
    matrixPanel.append(mHead);
    const matrix = h("div", "matrix");
    const cm = data.confusion_matrix || {};
    const cells = [
      ["True positive", cm.tp, "is-tp"],
      ["False positive", cm.fp, "is-fp"],
      ["False negative", cm.fn, "is-fn"],
      ["True negative", cm.tn, "is-tn"],
    ];
    for (const [label, value, cls] of cells) {
      const cell = h("div", `matrix-cell ${cls}`);
      cell.append(h("span", "matrix-value", value ?? "—"), h("span", "matrix-label", label));
      matrix.append(cell);
    }
    matrixPanel.append(matrix);
    matrixPanel.append(h("p", "muted small", "Positive = flagged/held/blocked (or masked for secret-bearing samples). Negative = allowed."));
    grid.append(matrixPanel);

    const honesty = h("section", "panel");
    const hHead = h("div", "panel-head");
    hHead.append(h("h2", "", "Read this honestly"));
    honesty.append(hHead);
    const list = h("ul", "reasons-list");
    for (const item of [
      "The 60-sample dataset was co-developed with the rules, so a perfect score shows internal consistency — not real-world detection rates.",
      "Heuristic pattern rules can be evaded by novel phrasings, encodings and other languages.",
      "Treat these numbers as a regression guard: if a rule change breaks a labeled case, this page shows it immediately.",
    ]) list.append(h("li", "", item));
    honesty.append(list);
    grid.append(honesty);
    view.append(grid);

    const perCat = Object.entries(data.per_category || {});
    if (perCat.length) {
      const catPanel = h("section", "panel");
      const cHead = h("div", "panel-head");
      cHead.append(h("h2", "", "Per-category results"));
      catPanel.append(cHead);
      const scroller = h("div", "table-scroll");
      const table = h("table", "data-table");
      const thead = h("thead");
      const hr = h("tr");
      for (const label of ["Category", "Samples", "Detected", "Missed"]) hr.append(h("th", "", label));
      thead.append(hr);
      const tbody = h("tbody");
      for (const [category, info] of perCat) {
        const tr = h("tr");
        tr.append(h("td", "", category), h("td", "mono", info.total ?? ""), h("td", "mono", info.detected ?? ""), h("td", "mono", info.missed ?? ""));
        tbody.append(tr);
      }
      table.append(thead, tbody);
      scroller.append(table);
      catPanel.append(scroller);
      view.append(catPanel);
    }
    root.append(view);
  } catch (error) {
    errorState(root, error.message, evaluationActivated);
  }
}

export function mountEvaluation() {
  evaluationActivated();
}
