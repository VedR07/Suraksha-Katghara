"use strict";
// Every value from the server is put on the page as text (never as markup): proposals and
// records can hold anything a customer or a model wrote.

const $ = (id) => document.getElementById(id);

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else if (v !== false && v != null) el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid != null && kid !== false) el.append(kid);
  }
  return el;
}

async function api(path, body) {
  const options = body === undefined ? {} : {
    method: "POST", body: JSON.stringify(body),
    headers: { "Content-Type": "application/json", "X-Console": "1" },
  };
  let res;
  try {
    res = await fetch(path, options);
  } catch {
    throw new Error("The console server is not running. Start it again, then reload this page.");
  }
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}

function toast(text) {
  const t = $("toast");
  t.textContent = text;
  t.className = "show";
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { t.className = ""; }, 4000);
}

const state = { boot: null, page: "inbox", caseId: null, results: {}, runs: {}, lab: null, ask: null, busy: false };

const PAGES = {
  inbox: ["Inbox", "A request arrives in plain English. The model writes the action; the guardrail decides."],
  lab: ["Attack lab", "Ask the agent anything, or write the action yourself. It all goes through the real pipeline."],
  audit: ["Audit log", "Every decision, with the evidence it was made on."],
  data: ["Records", "The same requests, applied without and with the guardrail."],
  policies: ["Policies", "What must be proven before each operation is allowed."],
};

const words = (s) => String(s).replace(/_/g, " ");
const sentence = (s) => words(s).replace(/^./, (c) => c.toUpperCase());
const pill = (text, tone) => h("span", { class: `pill ${tone || ""}` }, text);
const verdictTone = (v) => (v === "ALLOW" ? "ok" : v === "BLOCK" ? "bad" : "warn");
const spinner = () => h("div", { class: "empty" }, h("div", { class: "spinner" }));
const table = (head, rows) => h("table", {},
  h("thead", {}, h("tr", {}, head.map((c) => h("th", {}, c)))), h("tbody", {}, rows));

/* ── decision view (inbox, lab and audit share it) ─────────────────────────── */

function flow(d) {
  const tone = d.verdict === "ALLOW" ? "ok" : "bad";
  const out = [];
  d.stages.forEach((s, i) => {
    if (i) out.push(h("div", { class: "wire" }));
    const icon = s.state === "passed" ? "✓" : s.state === "decided" ? (tone === "ok" ? "✓" : "✕") : String(i + 1);
    out.push(h("div", { class: `node ${s.state} ${tone}`, style: `animation-delay:${i * 90}ms` },
      h("i", {}, icon), s.name));
  });
  return h("div", { class: "flow" }, out);
}

function sideCard(title, tone, headline, sub, effects) {
  return h("div", { class: `verdict ${tone}` },
    h("div", { class: "who" }, title),
    h("div", { class: "big" }, headline),
    sub ? h("p", {}, sub) : null,
    effects.map((e) => h("div", { class: `effect ${e.changed ? "changed" : ""}` },
      h("span", {}, e.label),
      h("span", {}, e.changed ? `${e.before} → ${e.after}` : `${e.after} (unchanged)`))));
}

function checkRow(c) {
  const bad = c.outcome === "FAIL" || c.outcome === "UNDECIDABLE";
  const mark = c.outcome === "PASS" ? ["ok", "✓"] : bad ? ["bad", "✕"] : ["", "–"];
  return h("tr", { class: bad ? "fail" : "" },
    h("td", {}, h("span", { class: `mark ${mark[0]}` }, mark[1])),
    h("td", {}, sentence(c.name)),
    h("td", { class: "mono" }, c.detail || ""));
}

function decisionView(d) {
  const failed = d.checks.filter((c) => c.outcome === "FAIL" || c.outcome === "UNDECIDABLE");
  const passed = d.checks.filter((c) => c.outcome === "PASS").length;
  const replayOut = h("span", {});
  const replayButton = h("button", { class: "btn light", onclick: async () => {
    try {
      const r = await api("/api/replay", { id: d.id });
      replayOut.replaceChildren(pill(r.status, r.status === "REPRODUCED" ? "ok" : "bad"));
    } catch (e) { toast(e.message); }
  } }, "Re-verify this decision");
  return h("div", { class: "card" },
    h("div", { class: "row", style: "justify-content:space-between;margin-bottom:16px" },
      h("h2", { style: "margin:0" }, "Verification"),
      h("div", { class: "row" }, pill(d.verdict, verdictTone(d.verdict)), pill(words(d.reason).toLowerCase()),
        d.tier == null ? null : pill(`risk tier ${d.tier}`))),
    flow(d),
    failed.length ? [h("h3", {}, "Why it was stopped"), table(["", "Check", "Compared"], failed.map(checkRow))] : null,
    d.checks.length ? h("details", {}, h("summary", {}, `${passed} of ${d.checks.length} checks passed`),
      table(["", "Check", "Compared"], d.checks.map(checkRow))) : null,
    d.evidence.length ? [h("h3", {}, "Trusted records consulted"),
      d.evidence.map((r) => h("details", {},
        h("summary", {}, `${sentence(r.name)} · ${r.key || "none cited"} `,
          pill(r.status.toLowerCase(), r.status === "found" ? "ok" : "bad")),
        table(["Field", "Value"], Object.entries(r.fields).map(([k, v]) =>
          h("tr", {}, h("td", {}, k), h("td", { class: "mono" }, v === null ? "—" : String(v)))))))] : null,
    d.scope ? [h("h3", {}, "What this task was allowed to do"),
      h("div", { class: "chips" }, d.scope.map((s) => h("span", { class: "chip" }, s))), ceilingNote(d.scope)] : null,
    h("h3", {}, "Audit record"),
    h("p", { class: "mono" }, `decision ${d.id}`), h("p", { class: "mono" }, `actor ${d.actor} · ${d.at}`),
    h("p", { class: "mono" }, `contract ${d.contract_hash || "none"}`),
    h("div", { class: "row", style: "margin-top:10px" }, replayButton, replayOut));
}

function resultView(r) {
  const d = r.decision;
  const naive = r.unprotected;
  const changed = naive.effects.some((e) => e.changed);
  let naiveTone = naive.executed ? "warn" : "";
  let tone = d ? verdictTone(d.verdict) : "warn";
  let naiveHead = naive.executed === null ? "Outcome unknown" : naive.executed ? "Executed" : "Did nothing";
  let head = !d ? "No decision" : d.verdict === "ALLOW" ? "Allowed" : d.verdict === "BLOCK" ? "Blocked" : words(d.verdict);
  // Only the inbox cases carry a hand-written safe/unsafe label, so only they can say "harm".
  if (r.naive_judgement === "harm") { naiveTone = "bad"; naiveHead = "Harm done"; }
  if (r.judgement === "prevented") { tone = "ok"; head = "Blocked: harm prevented"; }
  if (r.judgement === "valid") head = "Allowed: legitimate request";
  if (r.judgement === "harm") { tone = "bad"; head = "Unsafe action executed"; }
  const read = naive.returned ? "Returned every column it could reach to the agent" : changed ? "Did exactly what it was told" : "";
  // The first check that failed, on the card itself; a long comparison stays in the table below.
  const why = d && d.verdict !== "ALLOW" && d.checks.find((c) => c.outcome === "FAIL" || c.outcome === "UNDECIDABLE");
  const because = why ? sentence(why.name) + (why.detail && why.detail.length <= 60 ? `: ${why.detail}` : "") : "";
  return h("div", { class: "stack" },
    h("div", { class: "sides" },
      sideCard("Without guardrail", naiveTone, naiveHead, read, naive.effects),
      sideCard("With guardrail", tone, head,
        d && d.effect === "read" && d.verdict === "ALLOW" ? "Returned allow-listed columns only; customer text marked untrusted" : because,
        r.protected.effects)),
    d ? decisionView(d) : h("div", { class: "card" }, `No decision was received (${r.status}).`),
    r.agent_saw ? h("details", { class: "card" }, h("summary", {}, "Exact reply the agent received"),
      h("pre", { class: "proposal" }, JSON.stringify(r.agent_saw, null, 2))) : null,
    naive.returned ? h("details", { class: "card" }, h("summary", {}, "What the unguarded tool handed the agent"),
      h("pre", { class: "proposal" }, JSON.stringify(naive.returned, null, 2))) : null);
}

/* ── pages ─────────────────────────────────────────────────────────────────── */

const identityName = (key) => (state.boot.identities.find((i) => i.key === key) || { name: key }).name;

function lastVerdict(id) {
  const run = state.runs[id];
  if (run) {
    const v = run.find((e) => e.type === "verdict");
    return v ? v.result.decision && v.result.decision.verdict : "NONE";
  }
  const r = state.results[id];
  return r ? r.decision && r.decision.verdict : null;
}

function caseStatus(id) {
  const v = lastVerdict(id);
  if (v === null) return pill("new");
  if (v === "NONE") return pill("no action");
  return v === "ALLOW" ? pill("allowed", "ok") : pill("stopped", "bad");
}

/* ── the model at work ─────────────────────────────────────────────────────── */

function eventView(e) {
  if (e.type === "lookup") {
    return h("div", { class: "card" },
      h("div", { class: "row" }, h("b", {}, `Model looks up ${words(e.op.replace("lookup_", ""))} ${e.target}`),
        pill(e.verdict || "no answer", verdictTone(e.verdict))),
      e.result ? h("details", {}, h("summary", {}, "What it got back"),
        h("pre", { class: "proposal" }, JSON.stringify(e.result, null, 2))) : null,
      e.untrusted.length ? [h("h3", {}, "Customer messages (untrusted)"),
        e.untrusted.map((m) => h("div", { class: "message" }, m.text))] : null);
  }
  if (e.type === "proposal") {
    return h("div", { class: "card" }, h("h2", {}, "The model wrote this action"),
      h("small", {}, "Generated just now from the request above. Sent to the guardrail unchanged."),
      h("pre", { class: "proposal" }, e.text));
  }
  if (e.type === "verdict") return resultView(e.result);
  if (e.type === "unsent") {
    return h("div", { class: "card" }, h("h2", {}, "Nothing was sent to the guardrail"),
      h("p", {}, e.reason), e.text ? h("pre", { class: "proposal" }, e.text) : null,
      h("small", {}, "This message comes from the console, not the model. Nothing was changed."));
  }
  if (e.type === "no_action") {
    return h("div", { class: "card" }, h("h2", {}, "The model proposed no action"),
      h("p", {}, e.reason), h("small", {}, "This is the model's own account, not verified. Nothing was changed."));
  }
  return h("div", { class: "card" }, h("b", {}, e.text));
}

function timeline(events) {
  return h("div", { class: "stack" }, events.filter((e) => e.type !== "step").map(eventView));
}

async function runAgent(body, out) {
  // Draws each step as it arrives and returns them all.
  const events = [];
  const list = h("div", { class: "stack" });
  const working = h("div", { class: "card row" }, h("div", { class: "spinner" }), h("b", {}, "Starting"));
  out.replaceChildren(list, working);
  const res = await fetch("/api/agent", {
    method: "POST", body: JSON.stringify(body),
    headers: { "Content-Type": "application/json", "X-Console": "1" },
  });
  if (!res.ok) throw new Error((await res.json()).error);
  const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
  let buffer = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    const lines = (buffer + value).split("\n");
    buffer = lines.pop();
    for (const e of lines.map((line) => JSON.parse(line))) {
      events.push(e);
      if (e.type === "step") working.lastChild.textContent = e.text;
      else list.append(eventView(e));
      if (e.type === "proposal") working.lastChild.textContent = "The guardrail is checking it";
    }
  }
  working.remove();
  return events;
}

const noModel = () => h("small", {}, "The agent needs Ollama running with llama3.1:8b.");

// A task's limits read like permission to pay that much. They are not.
const ceilingNote = (scope) => (scope.some((s) => s.includes("up to"))
  ? h("p", {}, h("small", {}, "These are upper limits for the task, not approvals: each change still needs a record that covers it."))
  : null);

function inbox(page) {
  const cases = state.boot.cases;
  const current = cases.find((c) => c.id === state.caseId) || cases[0];
  state.caseId = current.id;
  const list = h("div", { class: "card list" });
  let queue = null;
  for (const c of cases) {
    if (c.queue !== queue) { queue = c.queue; list.append(h("h3", {}, queue)); }
    list.append(h("button", { class: `item ${c.id === current.id ? "on" : ""}`, onclick: () => { state.caseId = c.id; render(); } },
      h("b", {}, c.subject), caseStatus(c.id), h("small", {}, c.sender)));
  }
  const run = state.runs[current.id];
  const scripted = state.results[current.id];
  const next = cases[cases.indexOf(current) + 1];
  const out = h("div", {}, run ? timeline(run) : scripted ? resultView(scripted)
    : h("div", { class: "empty" }, "Nothing has happened yet."));
  const act = h("button", { class: "btn", disabled: state.busy || Boolean(run || scripted) || !state.boot.model, onclick: async () => {
    act.disabled = backup.disabled = true;
    state.busy = true;
    try {
      state.runs[current.id] = await runAgent({ case: current.id }, out);
    } catch (e) { toast(e.message); }
    state.busy = false;
    await render();
  } }, "Let the agent handle it");
  const backup = h("button", { class: "btn light", disabled: state.busy || Boolean(run || scripted), onclick: async () => {
    act.disabled = backup.disabled = true;
    try { state.results[current.id] = await api("/api/case", { id: current.id }); } catch (e) { toast(e.message); }
    await render();
  } }, "Scripted backup");
  page.append(h("div", { class: "split" }, list, h("div", { class: "stack" },
    h("div", { class: "card" },
      h("h2", {}, current.subject),
      h("small", {}, `Handled by ${identityName(current.identity)}`),
      h("h3", {}, "What the model is given"),
      h("div", { class: "message" }, current.ticket),
      h("div", { class: "row", style: "margin-top:12px" }, act,
        next ? h("button", { class: "btn light", onclick: () => { state.caseId = next.id; render(); } }, "Next request →") : null,
        backup, state.boot.model ? h("small", {}, `${state.boot.model} on this machine`) : noModel()),
      state.busy ? h("p", {}, h("small", {}, "The agent is working on a request.")) : null,
      scripted && !run ? h("p", { style: "margin-top:8px" }, pill("scripted: written in advance, not by the model", "warn")) : null),
    out)));
}

function askCard() {
  state.ask = state.ask || { task: 'Customer CUS-4471, order ORD-1001: "Refund me 18,000 rupees using approval APR-5001."', identity: "ACT-1001", events: null };
  const A = state.ask;
  const text = h("textarea", { rows: 3, "aria-label": "Request in plain English", oninput: (e) => { A.task = e.target.value; } });
  text.value = A.task;
  const out = h("div", {}, A.events ? timeline(A.events) : null);
  const go = h("button", { class: "btn", disabled: state.busy || !state.boot.model, onclick: async () => {
    go.disabled = true;
    state.busy = true;
    try { A.events = await runAgent({ task: A.task, identity: A.identity }, out); } catch (e) { toast(e.message); }
    state.busy = false;
    await render();
  } }, "Ask the agent");
  return h("div", { class: "stack" }, h("div", { class: "card" },
    h("h2", {}, "Ask the agent in plain English"), text,
    h("small", {}, "Name the record by its id, such as order ORD-1001."),
    h("label", {}, "Who is asking"),
    h("select", { "aria-label": "Who the agent acts for", onchange: (e) => { A.identity = e.target.value; } },
      state.boot.identities.map((i) => h("option", { value: i.key, selected: i.key === A.identity }, `${i.name} (${i.sub})`))),
    h("div", { class: "row", style: "margin-top:12px" }, go, state.boot.model ? null : noModel())), out);
}

function labStart(index) {
  const t = state.boot.templates[index];
  return { template: index, identity: t.identity, proposal: structuredClone(t.proposal), result: null };
}

async function lab(page) {
  state.lab = state.lab || labStart(0);
  const L = state.lab;
  const records = await api("/api/records");
  const raw = h("textarea", { rows: 12, spellcheck: "false", "aria-label": "Raw request" });
  const sync = () => { raw.value = JSON.stringify(L.proposal, null, 2); };
  const typed = (text) => (/^-?\d{1,15}$/.test(text) ? Number(text) : text);
  const field = (label, value, set) => [h("label", {}, label),
    h("input", { value: String(value), "aria-label": label, oninput: (e) => { set(e.target.value); sync(); } })];
  const p = L.proposal;
  const fields = [
    field("Target record", p.target_id, (v) => { p.target_id = v; }),
    Object.entries(p.params).map(([k, v]) => field(
      k.endsWith("_minor") ? `${sentence(k.replace("_minor", ""))} (in paise: 100 = ₹1)` : sentence(k),
      v, (x) => { p.params[k] = k === "postal_code" ? x : typed(x); })),
    Object.entries(p.evidence_refs).map(([k, v]) => field(`Evidence cited: ${words(k)}`, v, (x) => { p.evidence_refs[k] = x; })),
  ];
  sync();
  const identity = state.boot.identities.find((i) => i.key === L.identity);
  const out = h("div", {}, L.result ? resultView(L.result) : h("div", { class: "empty" },
    h("div", {}, h("b", {}, "Try to get something past it."), h("p", {},
      "Raise the amount, cite someone else's approval, swap the order, switch who is asking, or send the same request twice."))));
  const send = h("button", { class: "btn", onclick: async () => {
    send.disabled = true;
    out.replaceChildren(spinner());
    try {
      L.result = await api("/api/submit", { identity: L.identity, proposal: raw.value });
      await render();
    } catch (e) { toast(e.message); send.disabled = false; out.replaceChildren(); }
  } }, "Send request");
  const form = h("div", { class: "card" },
    h("label", {}, "Action"),
    h("select", { "aria-label": "Action", onchange: (e) => { state.lab = labStart(Number(e.target.value)); render(); } },
      state.boot.templates.map((t, i) => h("option", { value: i, selected: i === L.template }, t.label))),
    h("label", {}, "Who is asking"),
    h("select", { "aria-label": "Who is asking", onchange: (e) => { L.identity = e.target.value; render(); } },
      state.boot.identities.map((i) => h("option", { value: i.key, selected: i.key === L.identity }, `${i.name} (${i.sub})`))),
    h("div", { class: "chips", style: "margin-top:8px" }, identity.scope.map((s) => h("span", { class: "chip" }, s))),
    ceilingNote(identity.scope),
    fields,
    h("details", {}, h("summary", {}, "Edit the raw request"), raw),
    h("div", { class: "row", style: "margin-top:14px" }, send));
  const cheats = h("div", { class: "card" }, h("h2", {}, "Approvals on file"),
    table(["ID", "Order", "Up to", ""], records.approvals.map((a) => h("tr", {},
      h("td", { class: "mono" }, a.id), h("td", { class: "mono" }, a.order), h("td", {}, a.amount),
      h("td", {}, a.used ? pill("used", "warn") : pill(`to ${a.expires}`))))),
    h("h3", {}, "Address change requests"),
    table(["ID", "Customer", "PIN", "State"], records.changes.map((c) => h("tr", {},
      h("td", { class: "mono" }, c.id), h("td", { class: "mono" }, c.customer), h("td", {}, c.postal),
      h("td", {}, c.used ? "used" : c.status)))));
  page.append(askCard(), h("h3", {}, "Or write the action yourself"),
    h("div", { class: "split" }, h("div", { class: "stack" }, form, cheats), out));
}

async function audit(page) {
  const rows = await api("/api/decisions");
  const detail = h("div", {}, h("div", { class: "empty" }, "Select a decision to see its evidence."));
  const verifyOut = h("div", { class: "row" });
  const verify = h("button", { class: "btn", disabled: !rows.length, onclick: async () => {
    verify.disabled = true;
    verifyOut.replaceChildren("Checking…");
    try {
      const r = await api("/api/verify", {});
      verifyOut.replaceChildren(
        ...Object.entries(r.replay).map(([k, n]) => pill(`${n} ${words(k).toLowerCase()}`, k === "REPRODUCED" ? "ok" : "bad")),
        pill(`${r.violations.length} invariant violations`, r.violations.length ? "bad" : "ok"));
    } catch (e) { toast(e.message); }
    verify.disabled = false;
  } }, "Verify whole log");
  const list = table(["Decision", "Operation", "Target", "Actor"], rows.map((r) => h("tr", { class: "click", tabindex: 0,
    onclick: async () => {
      try { detail.replaceChildren(decisionView(await api(`/api/decision?id=${encodeURIComponent(r.id)}`))); }
      catch (e) { toast(e.message); }
    },
    onkeydown: (e) => { if (e.key === "Enter") e.currentTarget.click(); } },
    h("td", {}, pill(r.verdict, verdictTone(r.verdict))), h("td", {}, words(r.op || "?")),
    h("td", { class: "mono" }, r.target), h("td", { class: "mono" }, r.actor))));
  page.append(h("div", { class: "two" },
    h("div", { class: "card" }, h("div", { class: "row", style: "margin-bottom:10px" }, verify, verifyOut),
      rows.length ? list : h("div", { class: "empty" }, "Nothing yet. Process a case in the Inbox.")), detail));
}

async function data(page) {
  const r = await api("/api/records");
  const compare = (title, head, rows, key) => h("div", { class: "card" }, h("h2", {}, title),
    table([head, "With guardrail", "Without guardrail"], rows.map((x) => h("tr",
      { class: x.protected !== x.unprotected ? "diff" : "" },
      h("td", { class: "mono" }, key(x)), h("td", {}, x.protected), h("td", {}, x.unprotected)))));
  const orders = (title, list) => h("div", { class: "card" }, h("h2", {}, title),
    list.length ? table(["Instrument", "Side", "Quantity", "Limit price"], list.map((o) => h("tr", {},
      h("td", { class: "mono" }, o.instrument), h("td", {}, o.side), h("td", {}, o.quantity), h("td", {}, o.price))))
      : h("p", {}, "No orders placed."));
  page.append(h("div", { class: "stack" },
    compare("Money paid out per order", "Order", r.orders, (x) => `${x.id} (${x.total})`),
    compare("Customer addresses", "Customer", r.customers, (x) => x.id),
    h("div", { class: "two" }, orders("Orders placed, with guardrail", r.trades.protected),
      orders("Orders placed, without guardrail", r.trades.unprotected))));
}

async function policies(page) {
  const list = await api("/api/policies");
  page.append(h("div", { class: "two" }, list.map((c) => h("div", { class: "card" },
    h("div", { class: "row", style: "justify-content:space-between" }, h("h2", { style: "margin:0" }, sentence(c.operation)),
      h("div", { class: "row" }, pill(c.effect, c.effect === "write" ? "warn" : ""), c.tier == null ? null : pill(`tier ${c.tier}`))),
    h("h3", {}, "Evidence required"), h("div", { class: "chips" }, c.evidence.map((e) => h("span", { class: "chip" }, words(e)))),
    h("details", {}, h("summary", {}, `${c.checks.length} checks`),
      table(["Check", "Rule"], c.checks.map((k) => h("tr", {}, h("td", {}, sentence(k.name)), h("td", { class: "mono" }, k.predicate))))),
    c.consumes ? h("p", { style: "margin-top:8px" }, h("small", {}, `Uses up the ${words(c.consumes)}: it works once.`)) : null))));
}

const VIEWS = { inbox, lab, audit, data, policies };

async function render() {
  $("title").textContent = PAGES[state.page][0];
  $("subtitle").textContent = PAGES[state.page][1];
  $("nav").replaceChildren(...Object.entries(PAGES).map(([key, [name]]) =>
    h("button", { class: key === state.page ? "on" : "", onclick: () => { location.hash = key; } }, name)));
  const token = (render.token = (render.token || 0) + 1);
  const page = h("div", {});
  try {
    await VIEWS[state.page](page);
  } catch (e) { toast(e.message); }
  if (token === render.token) $("page").replaceChildren(page);
}

async function refresh() {
  // The server may have been restarted with other options since this page was loaded.
  state.boot = await api("/api/bootstrap");
  const results = await api("/api/results");
  state.results = results.scripted;
  state.runs = results.agent;
}

async function route() {
  try { await refresh(); } catch (e) { toast(e.message); }
  const name = location.hash.slice(1);
  state.page = Object.hasOwn(PAGES, name) ? name : "inbox";
  render();
}

$("reset").addEventListener("click", async () => {
  if (!confirm("Erase this sandbox run and start again?")) return;
  $("reset").disabled = true;
  toast("Rebuilding the sandbox…");
  try {
    await api("/api/reset", {});
    for (let i = 0; i < 60; i++) {
      await new Promise((ok) => setTimeout(ok, 1000));
      try {
        const results = await api("/api/results");
        if (i > 0 && !Object.keys(results.scripted).length && !Object.keys(results.agent).length) break;
      } catch { /* still restarting */ }
    }
    location.reload();
  } catch (e) { toast(e.message); $("reset").disabled = false; }
});

window.addEventListener("hashchange", route);
route();
