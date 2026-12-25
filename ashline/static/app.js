"use strict";
const $ = (q, el = document) => el.querySelector(q);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const TOKEN = $('meta[name="ashline-token"]').content;

/* ---------- server ---------- */
async function api(path, body) {
  const headers = { "X-Ashline-Token": TOKEN };
  if (body) headers["Content-Type"] = "application/json";
  let response;
  try {
    response = await fetch(path, { method: body ? "POST" : "GET", headers, body: body && JSON.stringify(body) });
  } catch {
    throw new Error("The Ashline server is not answering. Is `ashline ui` still running?");
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `Request failed (HTTP ${response.status}).`);
  return data;
}

/* ---------- state ---------- */
let D = null;            // GET /api/state
let R = null;            // GET /api/receipt
let dryRequest = null;   // the model request, before it is sent
const S = { view: 1, sel: 0, vault: null, provider: "", model: "", custom: false, busy: null, error: null, copied: null };
// Always the starting choice: an API key in the environment never selects an LLM.
const DETERMINISTIC = "Deterministic (no LLM)";
const CUSTOM = "custom";
const VAULT_KEPT = "Ashline does not rewrite .env because it is the local vault. Replace the value there after you rotate the key.";
const provider = () => D.providers.find(p => p.id === S.provider) || { id: "", needs_base_url: false };
const vault = () => D.vaults.find(v => v.id === S.vault);
const clock = iso => iso ? iso.slice(11, 19) + " UTC" : "";
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const modelChoice = () => S.provider ? { provider: S.provider, model: S.model || null, base_url: S.custom ? $("#baseUrl").value.trim() || null : null } : {};
// A custom choice is complete once it names a model (and a base URL for a local server).
const choiceReady = () => !!S.provider && !!S.model && !(S.custom && provider().needs_base_url && !$("#baseUrl").value.trim());

/* ---------- icons ---------- */
const svg = (body, s = 14, cls = "") => `<svg class="${cls}" width="${s}" height="${s}" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`;
const I = {
  pass: s => svg('<circle cx="8" cy="8" r="6.4"/><path d="m5.4 8.2 1.8 1.8 3.5-3.8"/>', s, "pass"),
  fail: s => svg('<circle cx="8" cy="8" r="6.4"/><path d="m5.9 5.9 4.2 4.2m0-4.2-4.2 4.2"/>', s, "fail"),
  wait: s => svg('<circle cx="8" cy="8" r="6.4"/><path d="M8 5v3.4M8 11h.01"/>', s, "wait"),
  todo: s => svg('<circle cx="8" cy="8" r="6.4"/>', s, "t3"),
  spin: svg('<path d="M8 1.6A6.4 6.4 0 1 1 1.6 8"/>', 14, "spin"),
  check: svg('<path d="m3 8.5 3.2 3.2L13 4.8"/>'),
  scan: svg('<circle cx="7" cy="7" r="4.6"/><path d="m10.5 10.5 3.3 3.3"/>'),
  play: svg('<path d="M4.5 3v10l8-5z"/>'),
  send: svg('<path d="M3 8h9.5M8.8 4.2 12.6 8l-3.8 3.8"/>'),
  copy: svg('<rect x="5.5" y="5.5" width="8" height="8" rx="1.5"/><path d="M10.5 5.5V4A1.5 1.5 0 0 0 9 2.5H4A1.5 1.5 0 0 0 2.5 4v5A1.5 1.5 0 0 0 4 10.5h1.5"/>')
};
const ext = (url, text) => /^https:\/\//.test(url) ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(text)}</a>` : esc(text);
const bare = url => url.replace("https://", "").replace(/#.*$/, "");
const consoleLink = f => f.console_url ? ext(f.console_url, bare(f.console_url)) : f.docs ? ext(f.docs.url, f.docs.title) : "Your provider's console";

/* ---------- text painting ---------- */
const mark = html => html.replace(/SEC-\d{3,}/g, '<span class="red">$&</span>');
function paint(text) {
  const re = /((?:#|\/\/).*$)|("[^"]*"|'[^']*')|\b(import|from|def|class|return|None|True|False|const|let|var|function|export|if|else)\b|\b(\d+)\b|\b([A-Za-z_]\w*)(?=\()/g;
  let out = "", at = 0, m;
  while ((m = re.exec(text))) {
    out += esc(text.slice(at, m.index));
    out += `<span class="${m[1] ? "c" : m[2] ? "s" : m[3] ? "k" : m[4] ? "n" : "f"}">${esc(m[0])}</span>`;
    at = m.index + m[0].length;
  }
  return mark(out + esc(text.slice(at)));
}
const paintJSON = text => esc(text).replace(/&quot;((?:(?!&quot;)[^\\]|\\.)*)&quot;(\s*:)?|\b(true|false|null|\d+)\b/g, (m, s, colon, lit) =>
  lit ? `<span class="n">${lit}</span>` : `<span class="${colon ? "key" : "s"}">${m}</span>`);

function diffHTML(rows) {
  let L = "", R = "";
  const line = (cls, n, sign, t) => `<div class="ln ${cls}"><span>${n ?? ""}</span><span>${sign}</span><span>${t}</span></div>`;
  for (let i = 0; i < rows.length; i++) {
    const [kind, a, b, text] = rows[i];
    if (kind === "=") { L += line("", a, "", paint(text)); R += line("", b, "", paint(text)); }
    else if (kind === "@") { const h = line("hunk", "", "", "unchanged lines hidden"); L += h; R += h; }
    else {
      const del = [], add = [];
      while (rows[i] && "+-".includes(rows[i][0])) { (rows[i][0] === "-" ? del : add).push(rows[i]); i++; }
      i--;
      for (let j = 0; j < Math.max(del.length, add.length); j++) {
        L += del[j] ? line("del", del[j][1], "−", paint(del[j][3])) : line("gap", "", "", "");
        R += add[j] ? line("add", add[j][2], "+", paint(add[j][3])) : line("gap", "", "", "");
      }
    }
  }
  return [L, R];
}

/* ---------- status words ---------- */
/* A key that is no longer in the code and was never stored has no variable. */
const nameOf = f => f.env_var || `${f.provider} key`;
const answer = code => code ? `HTTP ${code}` : "no answer";
function statusOf(f) {
  if (f.old_key_status === "live") return ["fail", "Old Key Still Live"];
  if (f.old_key_status === "revoked") {
    if (f.new_key_status === "live") return ["pass", "Old key revoked, new key works"];
    if (f.new_key_status === "revoked") return ["fail", "Old key revoked, new key rejected"];
    return ["pass", "Old key revoked"];
  }
  if (f.old_key_status === "unknown") return ["wait", `Not proven revoked (${answer(f.old_http_code)})`];
  if (D.checked_at) return ["wait", "Could not be checked"];
  if (f.encoded_in_file) return ["wait", "Still in the file, encoded"];
  if (f.replaced) return ["wait", "Replaced, old key not checked"];
  return f.in_working_tree ? ["wait", "Still in the code"] : ["wait", "Only in git history"];
}

/* ---------- handoff buttons ---------- */
/* Copying the prompt always works. T3 Code is offered first only where t3 is installed. */
const promptBtn = (id, f) => `<button class="btn sm" id="${esc(id)}" data-prompt="${esc(f.handle)}" title="Copy a redacted cleanup prompt for any coding agent">${S.copied === id ? I.check + "Copied" : I.copy + "Copy prompt"}</button>`;
const t3Btn = (id, f, label, cls = "") => `<button class="btn sm ${cls}" id="${esc(id)}" data-t3="${esc(f.handle)}">${cls ? "" : I.send}${label}</button>`;

/* ---------- view 1 ---------- */
function renderSide() {
  const f = D.findings[S.sel];
  const list = D.findings.map((x, n) => {
    const [k, t] = statusOf(x);
    return `<button class="item" id="item${n}" data-item="${n}" aria-current="${n === S.sel}">
      <span class="nm">${esc(nameOf(x))}</span><span class="id">${esc(x.handle)}</span>
      <span class="full t2 mono">${esc(x.provider)} · ${esc(x.file_path)}:${x.line}</span>
      <span class="full st ${k}">${I[k](13)}${esc(t)}</span></button>`;
  }).join("");
  const step = (k, title, body) => `<li class="step">${I[k](16)}<div><b>${title}</b>${body}</div></li>`;
  const old = f.old_key_status, fresh = f.new_key_status, done = !f.encoded_in_file && (f.replaced || !f.in_working_tree);
  const steps = [
    step(done ? "pass" : "todo", f.encoded_in_file ? "Replace the encoded copy by hand" : f.replaced ? "Replaced in code" : done ? "Not in the current code" : f.in_vault_file ? (D.vault_file_tracked ? "Committed .env file" : "Kept in .env (local vault)") : "Replace in code",
      `<p>${esc(f.file_path)}, line ${f.line}${f.in_vault_file && !done ? (D.vault_file_tracked ? ". Untrack it: git rm --cached .env" : ". " + VAULT_KEPT) : ""}</p>`),
    step(f.replaced ? "pass" : "todo", f.replaced ? "Old value stored in vault" : f.env_var ? "Old value goes to the vault" : "Old value is not in the vault", `<p>${f.env_var ? `${esc(vault().label)}, as ${esc(f.env_var)}` : "It is no longer in the code, so nothing needs it"}</p>`),
    step(old === "revoked" ? "pass" : old === "live" ? "fail" : old ? "wait" : "todo",
      old === "revoked" ? "Old key revoked" : old === "live" ? '<span class="fail">Old Key Still Live</span>' : old ? "Not proven revoked" : "Revoke the old key",
      `<p>${old ? `Provider answered ${answer(f.old_http_code)}` : f.can_check ? "Then run the Deterministic Check" : "Ashline has no check for this provider"}</p>${consoleLink(f)}${f.docs ? '<p class="t3">Docs found with Exa</p>' : ""}`),
    step(fresh === "live" ? "pass" : fresh === "revoked" ? "fail" : "todo",
      fresh === "live" ? "New key works" : fresh === "revoked" ? "New key rejected" : "Put the new key in the vault",
      `<p>${fresh && fresh !== "unknown" ? `Provider answered ${answer(f.new_http_code)}` : f.env_var ? `Replace the old value of ${esc(f.env_var)}` : "Ashline does not know its entry, so it cannot check the new key"}</p>`)
  ].join("");
  $("#side").innerHTML = `
    <div class="side-h"><h2>${plural(D.summary.total, "leaked key")} found</h2><p>${D.summary.in_working_tree ? `${D.summary.in_working_tree} still in the code` : "None left in the current code"}</p></div>
    ${list}
    <ol class="steps"><h2>Progress for ${esc(f.handle)}</h2>${steps}</ol>
    <div class="hist"><b>Git history still has these keys</b>Rewriting code does not remove a secret from past commits. Revoking the key is what kills it. To clean the history as well, use ${ext("https://github.com/newren/git-filter-repo", "git-filter-repo")} or ${ext("https://rtyley.github.io/bfg-repo-cleaner/", "BFG Repo-Cleaner")}.</div>`;
}
function guardHTML() {
  const p = D.preview, sent = p && p.request, req = sent || (S.provider ? dryRequest : null);
  const [icon, big, text] =
    req && req.blocked ? ["fail", "Request blocked", "A found key was in the request, so it was not sent."]
    : sent ? ["pass", "0 raw secrets sent", "The model received a handle for each found key, never the key."]
    : req ? ["pass", "0 raw secrets", "This is the request the model would get. It has not been sent."]
    : ["pass", "No model request", "The built-in rewrite uses no LLM. For messy code you can pick one under Rewriter."];
  const body = req && req.body
    ? mark(paintJSON(JSON.stringify(req.body, null, 2)).replace(/\\n/g, "\n    ").replace(/\\(&quot;)/g, "$1"))
    : req && req.blocked ? "Withheld because it contains a found key." : "Nothing was sent.";
  return `<div class="guard">
    <div class="g-l"><h2>Leak Guard</h2><div class="big">${I[icon](18)}${big}</div><p>${text}</p>
      <p>Every model request is scanned before it leaves, and blocked if it holds a found key. Secrets that gitleaks did not find are not covered.</p>
      ${p && p.model_error ? `<p class="wait">${esc(p.model_error)}. The built-in rewrite was used instead.</p>` : ""}</div>
    <div class="g-r"><div class="c-head"><b>${sent ? "Request sent" : "Request preview"}</b>${req ? `<span class="mono t3">${esc(req.model)} · ${esc(req.host)}${esc(req.path)}</span><span class="note">Line breaks shown for reading</span>` : ""}</div><pre tabindex="0" aria-label="Model request">${body}</pre></div></div>`;
}
function renderDetail() {
  const f = D.findings[S.sel], p = D.preview;
  const file = p && p.files.find(x => x.handles.includes(f.handle));
  let main;
  if (file && file.withheld) main = `<div class="empty pane"><h2>Diff withheld</h2><p>Leak Guard found a key in another encoding in this file, so the diff is not shown. Open the file yourself to review it.</p></div>`;
  else if (file) {
    const [L, R] = diffHTML(file.rows);
    main = `<div class="diff"><div class="side-a"><div class="c-head"><b>Before</b>The key was written in the file. Hidden here too.</div><div class="code" tabindex="0" aria-label="Code before">${L}</div></div>
      <div class="side-b"><div class="c-head"><b>After</b>${p.applied ? "Written to disk" : "Preview, not written yet"}</div><div class="code" tabindex="0" aria-label="Code after">${R}</div></div></div>`;
  } else main = `<div class="empty pane"><h2>${f.in_vault_file && f.in_working_tree ? (D.vault_file_tracked ? "This .env file is committed" : "Kept in .env (local vault)") : f.in_working_tree ? "No preview yet" : f.encoded_in_file ? "Replace this one by hand" : "Nothing to rewrite"}</h2>
    <p>${f.in_vault_file && f.in_working_tree ? (D.vault_file_tracked ? "It is also the local vault, so Ashline does not rewrite it. Untrack it with git rm --cached .env." : VAULT_KEPT) : f.in_working_tree ? "Run a sweep preview to see the change." : f.encoded_in_file ? "The file holds this key in base64, URL or hex form, which Ashline does not rewrite. Edit the file yourself, then revoke the key." : "This key is not in the current files, but it is still in git history. Revoke it, then run the Deterministic Check."}</p></div>`;
  const warnings = (p && p.warnings || []).filter(w => w.startsWith(f.handle + " "));
  $("#detail").innerHTML = `
    <div class="d-head"><h1>${esc(nameOf(f))}</h1><span class="t2">Leaked ${esc(f.provider)} key in <span class="mono">${esc(f.file_path)}:${f.line}</span></span><div class="d-act">${D.t3_installed ? "" : t3Btn("t3Open", f, "T3 Code (optional)", "quiet")}${promptBtn("promptOpen", f)}${D.t3_installed ? t3Btn("t3Open", f, "Send to T3 Code") : ""}</div></div>
    ${warnings.map(w => `<div class="banner wait"><strong>Check by hand</strong><p>${esc(w)}</p></div>`).join("")}${main}${guardHTML()}`;
}

/* ---------- view 2 ---------- */
const cell = (status, code, missing) => {
  if (!status) return `<span class="res t3">${I.todo()}${missing}</span>`;
  const k = { revoked: "pass", live: "fail" }[status] || "wait";
  const word = { revoked: "Revoked", live: "Still Live" }[status] || "Unknown";
  return `<span class="res ${k}">${I[k]()}<span class="mono">${code ? "HTTP " + code : "No answer"}</span>${word}</span>`;
};
function newCell(f) {
  if (!f.new_key_status || (f.new_key_status === "unknown" && !f.new_http_code)) return `<span class="res t3">${I.todo()}Not replaced yet</span>`;
  const k = { live: "pass", revoked: "fail" }[f.new_key_status] || "wait";
  return `<span class="res ${k}">${I[k]()}<span class="mono">HTTP ${esc(f.new_http_code)}</span>${{ live: "Works", revoked: "Rejected" }[f.new_key_status] || "Unknown"}</span>`;
}
function renderChecks() {
  const checked = !!D.checked_at, live = D.summary.live, unproven = D.findings.filter(f => f.old_key_status !== "revoked" && f.old_key_status !== "live").length;
  const title = S.busy === "check" ? "Asking each provider about its keys" : !checked ? "Old keys have not been checked yet"
    : live ? `${plural(live, "old key")} still ${live === 1 ? "works" : "work"}` : unproven ? `${plural(unproven, "old key")} not proven revoked` : "All old keys are revoked";
  const rows = D.findings.map(f => {
    const [k, t] = checked ? statusOf(f) : ["todo", "Not checked"], bad = f.old_key_status === "live";
    const why = !f.can_check ? "No built-in check for this provider" : checked && !f.old_key_status ? "Needs both halves of the AWS key"
      : f.old_key_status === "unknown" ? (f.old_http_code === 403 ? "403 can mean missing permission or scope" : "Never counted as revoked") : bad ? "Revoke it, then check again" : "";
    return `<tr><td><span class="top"><b class="mono b500">${esc(nameOf(f))}</b><span class="mono t3">${esc(f.handle)}</span></span><span class="sub mono">${esc(f.provider)}</span></td>
      <td class="${bad ? "bad" : ""}">${cell(f.old_key_status, f.old_http_code, "Not checked")}</td><td>${newCell(f)}</td>
      <td class="${bad ? "bad" : ""}"><span class="res ${k === "todo" ? "t3" : k}">${I[k]()}${f.verified ? "Verified" : bad ? "Unrevoked Key" : k === "todo" ? "Not checked" : f.old_key_status === "revoked" ? esc(t) : "Not proven"}</span><span class="sub">${why}</span></td>
      <td><div class="act"><div><span class="top">${consoleLink(f)}</span><span class="sub">${f.docs ? "Docs found with Exa" : "Rotate and revoke here"}</span></div>${D.t3_installed ? t3Btn("t3Row" + f.handle, f, "Send to T3 Code") : promptBtn("promptRow" + f.handle, f)}</div></td></tr>`;
  }).join("");
  const log = D.check_log.map(e => {
    const f = D.findings.find(x => x.handle === e.handle), status = f && f[e.key + "_key_status"];
    const k = !e.http_code || status === "unknown" ? "wait" : (status === "live") === (e.key === "new") ? "pass" : "fail";
    return `<div class="${k === "fail" ? "bad" : ""}"><span class="t3">${esc(e.at.slice(11, 19))}</span><span>${esc(e.handle)}</span><span>${esc(e.key)} key</span><span class="${k}">${esc(e.http_code || "no answer")} ${esc(status || "")}</span><span class="t3">${e.ms === null ? "" : e.ms + " ms"}</span><span>${esc(e.method)} ${esc(e.url)}</span></div>`;
  }).join("");
  $("#v2").innerHTML = `
    <div class="v-head"><div><h1>${title}</h1><p>Read-only requests from this computer. Each key goes to the provider Ashline matched it to, and to nobody else. No AI is involved.</p></div>
      <span class="t3 nowrap">${checked ? `Last checked ${clock(D.checked_at)}` : ""}</span></div>
    <div class="cols">
      <div class="box t-box"><table id="checks"><colgroup><col id="w1"><col id="w2"><col id="w3"><col id="w4"><col></colgroup>
        <thead><tr><th scope="col">Leaked key</th><th scope="col">Old key</th><th scope="col">New key</th><th scope="col">Result</th><th scope="col">Revocation console</th></tr></thead><tbody>${rows}</tbody></table></div>
      <div class="box"><div class="b-h"><h2>Requests made</h2><span class="t3">Every call from the latest check</span></div><div class="log" tabindex="0" aria-label="Requests made">${log || '<p class="none">No requests yet.</p>'}</div></div>
      <div class="box"><div class="b-h"><h2>How the result is decided</h2></div><dl class="rules">
        <div><dt class="pass">Old key: a clear refusal</dt><dd>Revoked. Anthropic and GitHub: 401. OpenAI: 401 with invalid_api_key. Stripe: 401 with api_key_expired. AWS: 403 InvalidClientTokenId from every AWS cloud. Slack: ok:false with a dead-token error.</dd></div>
        <div><dt class="fail">Old key: 200 (Slack: ok:true)</dt><dd>Still live. Anyone holding the leak can use it.</dd></div>
        <div><dt class="wait">Any other 401 or 403</dt><dd>Unknown. The key may only lack a permission, or belong to another service or server, so this does not prove revocation.</dd></div>
        <div><dt class="wait">Anything else</dt><dd>Unknown. Rate limits, server errors and no answer are never counted as revoked.</dd></div></dl></div>
    </div>`;
}

/* ---------- view 3 ---------- */
/* Renders the Markdown that Ashline itself writes: headings, lists, tables, bold. */
function markdownHTML(text) {
  const inline = t => esc(t.replace(/\\([\\`|[\]])/g, "$1").replace(/&lt;/g, "<").replace(/&amp;/g, "&")).replace(/\*\*(.+?)\*\*/g, "<b>$1</b>");
  const cells = l => l.split(/(?<!\\)\|/).slice(1, -1).map(c => c.trim());
  const out = [], lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    if (/^#+ /.test(l)) out.push(`<h1>${inline(l.replace(/^#+ /, ""))}</h1>`);
    else if (l.startsWith("- ")) {
      const items = [];
      while (lines[i] && lines[i].startsWith("- ")) items.push(`<li>${inline(lines[i++].slice(2))}</li>`);
      i--; out.push(`<ul>${items.join("")}</ul>`);
    } else if (l.startsWith("|")) {
      const head = cells(l), body = [];
      for (i += 2; lines[i] && lines[i].startsWith("|"); i++) body.push(cells(lines[i]));
      i--; out.push(`<table><thead><tr>${head.map(c => `<th>${inline(c)}</th>`).join("")}</tr></thead><tbody>${body.map(r => `<tr>${r.map(c => `<td>${inline(c)}</td>`).join("")}</tr>`).join("")}</tbody></table>`);
    } else if (l.trim()) out.push(`<p>${inline(l)}</p>`);
  }
  return out.join("");
}
const copyBtn = (id, label) => `<button class="btn sm" id="${id}" data-copy="${id}">${S.copied === id ? I.check + "Copied" : I.copy + label}</button>`;
const receiptText = () => JSON.stringify(R.receipt, null, 2) + "\n";
function renderReceipt() {
  if (!R || !R.exists) {
    $("#v3").innerHTML = `<div class="empty"><h2>No receipt yet</h2><p>Apply a sweep, or run the Deterministic Check once no key is left in the code. Ashline then writes and signs .ashline/receipt.json.</p></div>`;
    return;
  }
  const k = R.gate === "pass" ? "pass" : "fail", valid = R.signature === "valid";
  const notHead = R.receipt && !R.made_for_head ? `<p class="wait">The receipt names commit ${esc(R.receipt.commit_sha)}, and HEAD is ${esc(R.head_commit)}. The PR Gate does not compare them.</p>` : "";
  $("#v3").innerHTML = `
    <div class="rc"><div class="p-h"><h2 class="mono">${esc(R.path)}</h2>${R.receipt ? copyBtn("copyJson", "Copy JSON") : ""}</div>
      <div class="json" tabindex="0" aria-label="Receipt file">${R.receipt ? receiptText().trimEnd().split("\n").map((l, i) => `<div class="${/"old_key_status": "live"/.test(l) ? "bad" : ""}"><span>${i + 1}</span><span>${paintJSON(l)}</span></div>`).join("") : '<p class="none">The receipt could not be read.</p>'}</div>
      <div class="rc-f">${I[valid ? "pass" : "fail"](16)}<p><b>Signature ${esc(R.signature)}.</b> ${valid ? "Any edit breaks it. " : "Do not trust its contents. "}The file holds fingerprints, never keys.</p></div></div>
    <div class="pr"><div class="p-h"><h2>Pull request preview</h2><span class="t3">What the PR Gate reports if you commit this receipt</span></div>
      <div class="pr-b">
        <div class="box ck-box"><div class="ck-h">${I[k](22)}<div><h2>PR Gate: ${k === "pass" ? "PASS" : "BLOCKED"}</h2><p>${k === "pass" ? "Every old key in this receipt is revoked." : plural(R.errors.length, "reason") + " below."}</p>${notHead}</div></div>
          ${R.errors.map(e => `<div class="ck">${I.fail()}<span>${esc(e)}</span></div>`).join("")}</div>
        <div class="box"><div class="cm-h"><span class="av"><svg width="14" height="14" viewBox="0 0 18 18" fill="#ededef" aria-hidden="true"><path d="M0 8h6v2H0zM7 4h8v6H7zM16 8h2v2h-2zM0 13h18v2H0z"/></svg></span><b class="b500">PR comment</b>${copyBtn("copyMd", "Copy comment")}</div><div class="md">${markdownHTML(R.comment)}</div></div>
      </div></div>`;
}

/* ---------- shell ---------- */
function renderShell() {
  $("#repo").innerHTML = `<b>${esc(D.repo)}</b><i>·</i>commit ${esc(D.commit)}<i>·</i>${esc(location.host)}`;
  document.title = `Ashline · ${D.repo}`;
  $("#foot").textContent = `Runs only on this computer (127.0.0.1). Ashline ${D.version}. Commits scanned ${clock(D.scanned_at)}.`;
  document.querySelectorAll(".tab").forEach(t => {
    const on = +t.dataset.view === S.view;
    t.setAttribute("aria-selected", on); t.tabIndex = on ? 0 : -1;
  });
  [1, 2, 3].forEach(n => { $("#v" + n).hidden = n !== S.view; });
  const [k, word] = { pass: ["pass", "PASS"], blocked: ["fail", "BLOCKED"] }[D.gate] || ["wait", "NO RECEIPT"];
  $("#gate").className = "gate k-" + k;
  $("#gate").innerHTML = `${I[k]()}<span>PR Gate</span>${word}`;
  $("#btnVault .val").textContent = vault().label;
  $("#customProvider").hidden = !S.custom;
  $("#modelId").hidden = !S.custom;
  $("#baseUrl").hidden = !(S.custom && provider().needs_base_url);
  const face = (id, name, idle, busyText, icon, off) => {
    const b = $(id);
    b.disabled = !!S.busy || off; b.classList.toggle("busy", S.busy === name);
    b.innerHTML = S.busy === name ? I.spin + busyText : icon + idle;
  };
  const pending = D.preview && !D.preview.applied;
  face("#rescan", "scan", "Rescan", "Scanning…", "", false);
  face("#runSweep", "sweep", "Run Blind Sweep", "Planning…", I.scan, !D.summary.in_working_tree);
  face("#runCheck", "check", "Run Deterministic Check", "Checking keys…", I.play, !D.findings.length);
  $("#error").hidden = !S.error;
  if (S.error) $("#error").innerHTML = `${I.fail(16)}<strong>Error</strong><p>${esc(S.error)}</p><button class="btn sm" id="dismiss">Dismiss</button>`;
  const live = D.findings.filter(f => f.old_key_status === "live");
  $("#live-key").hidden = !live.length;
  if (live.length) $("#live-key").innerHTML = `${I.fail(16)}<strong>Unrevoked Key: ${esc(live.map(f => f.handle).join(", "))} (Old Key Still Live)</strong><p>The provider still accepts ${live.length === 1 ? "this key" : "these keys"}. Changing the code does not revoke a key.</p>`;
  $("#plan").hidden = !pending;
  if (pending) $("#plan").innerHTML = `<strong>Preview only</strong><p>Apply it to rewrite ${plural(D.preview.files.length, "file")}, store the old values in ${esc(D.vaults.find(v => v.id === D.preview.vault).label)} and sign a receipt.</p><button class="btn sm main" id="apply" ${S.busy ? "disabled" : ""}>${S.busy === "apply" ? I.spin + "Writing…" : "Apply sweep"}</button>`;
}
function render() {
  const id = document.activeElement && document.activeElement.id;
  renderShell();
  S.sel = Math.min(S.sel, Math.max(0, D.findings.length - 1));
  if (!D.findings.length && S.view !== 3) {
    const empty = `<div class="empty"><h2>No leaked secrets found</h2><p>gitleaks found nothing in this repository's commits. Uncommitted changes are not scanned here. Use ashline scan --staged for staged ones.</p></div>`;
    $("#side").innerHTML = ""; $("#detail").innerHTML = empty; $("#v2").innerHTML = empty;
  } else {
    if (S.view === 1) { renderSide(); renderDetail(); }
    if (S.view === 2) renderChecks();
    if (S.view === 3) renderReceipt();
  }
  const el = id && document.getElementById(id);
  if (el && el !== document.activeElement) el.focus({ preventScroll: true });
}
const say = t => { $("#say").textContent = t; };
const go = v => { S.view = v; render(); };
const pick = n => { if (!D.findings.length) return; S.sel = (n + D.findings.length) % D.findings.length; S.view = 1; render(); };

/* ---------- actions ---------- */
async function run(name, work, done) {
  if (S.busy) return;
  S.busy = name; S.error = null; render();
  try {
    D = await work();
    R = await api("/api/receipt");
    if (done) say(done);
  } catch (e) {
    S.error = e.message;
  }
  S.busy = null; render();
}
const preview = choice => api("/api/sweep/preview", { vault: S.vault, ...choice });
const runSweep = () => { if (!D.summary.in_working_tree) return; S.view = 1; run("sweep", () => preview(modelChoice()), "Sweep preview ready"); };
const runCheck = () => { if (!D.findings.length) return; S.view = 2; run("check", () => api("/api/check", { vault: S.vault }), "Deterministic Check done"); };
const apply = () => run("apply", () => api("/api/sweep/apply", { plan_id: D.preview.plan_id }), "Sweep applied");
/* A first preview without a model: local, and writes nothing. */
const quietPreview = () => D.findings.some(f => f.in_working_tree && !f.in_vault_file) && run("sweep", () => preview({}));
const rescan = async () => {
  await run("scan", () => api("/api/scan", {}), "Scan done");
  if (S.error) return;
  await quietPreview();
  // A successful inspect() clears the banner, which must not hide why the preview was refused.
  const refused = S.error;
  await inspect();
  if (refused && !S.error) { S.error = refused; render(); }
};
let inspection = 0;
async function inspect() {
  const mine = ++inspection;
  dryRequest = null;
  if (choiceReady()) {
    try {
      const data = await api("/api/guard", modelChoice());
      if (mine !== inspection) return;
      dryRequest = data.request;
      S.error = null;
    } catch (e) {
      if (mine === inspection && !/still running/.test(e.message)) S.error = e.message;
    }
  }
  render();
}

/* ---------- copy ---------- */
async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch { /* fall through */ }
  const ta = document.createElement("textarea");
  ta.value = text; ta.className = "sr";
  ($("#t3").open ? $("#t3") : document.body).append(ta); ta.select();
  let ok = false;
  try { ok = document.execCommand("copy"); } catch { /* not allowed */ }
  ta.remove();
  return ok;
}
async function copyAs(id, text) {
  if (!await copyText(text)) { S.error = "The browser refused to copy."; render(); return; }
  S.copied = id; render(); say("Copied");
  setTimeout(() => { if (S.copied === id) { S.copied = null; render(); } }, 1500);
}
const copy = id => copyAs(id, id === "copyJson" ? receiptText() : R.comment);
async function copyPrompt(handle, id) {
  try { await copyAs(id, (await api("/api/t3/prompt?" + new URLSearchParams({ handle }))).prompt); }
  catch (e) { S.error = e.message; render(); }
}

/* ---------- selectors ---------- */
const menus = {};
function buildMenu(root) {
  const key = root.dataset.sel, btn = $("button", root), ul = $("ul", root);
  const options = () => D.vaults.map(v => [v.id, v.label, v.note]);
  let cur = 0;
  const show = i => { const n = ul.children.length; cur = (i + n) % n; [...ul.children].forEach((li, j) => li.classList.toggle("cur", j === cur)); ul.setAttribute("aria-activedescendant", `${key}-${cur}`); };
  const close = back => { if (ul.hidden) return; ul.hidden = true; btn.setAttribute("aria-expanded", "false"); if (back) btn.focus(); };
  const open = () => {
    Object.values(menus).forEach(m => m.close());
    ul.innerHTML = options().map(([id, label, note], i) => `<li role="option" id="${key}-${i}" data-i="${i}" aria-selected="${id === S[key]}">${esc(label)} <small>${esc(note)}</small>${I.check}</li>`).join("");
    ul.hidden = false; btn.setAttribute("aria-expanded", "true"); show(Math.max(0, options().findIndex(o => o[0] === S[key]))); ul.focus();
  };
  const choose = async i => {
    S[key] = options()[i][0]; close(true); render();
    // No preview yet also covers one refused because of the vault chosen before.
    if (!D.preview || !D.preview.applied) quietPreview();
  };
  btn.addEventListener("click", () => ul.hidden ? open() : close(true));
  btn.addEventListener("keydown", e => { if (e.key === "ArrowDown") { e.preventDefault(); open(); } });
  ul.addEventListener("click", e => { const li = e.target.closest("li"); if (li) choose(+li.dataset.i); });
  ul.addEventListener("mousemove", e => { const li = e.target.closest("li"); if (li && +li.dataset.i !== cur) show(+li.dataset.i); });
  ul.addEventListener("keydown", e => {
    e.stopPropagation();
    if (e.key === "ArrowDown") show(cur + 1); else if (e.key === "ArrowUp") show(cur - 1);
    else if (e.key === "Enter" || e.key === " ") choose(cur); else if (e.key === "Escape") close(true);
    else if (e.key === "Tab") { close(true); return; } else return;
    e.preventDefault();
  });
  menus[key] = { open, close, root };
}

/* ---------- Send to T3 Code ---------- */
const T = { environments: [], project: "", threads: null, thread: null, prompt: "", sending: false, from: null, turn: 0, error: null };
const field = id => $(id).value.trim();
const t3Existing = () => $('input[name="t3dest"]:checked').value === "existing";
const t3Env = () => T.environments[+$("#t3Env").value] || { kind: "custom" };
function t3Target() {
  const env = t3Env(), local = env.kind === "local";
  return { kind: env.kind, label: env.kind === "custom" ? field("#t3Label") : env.label, ssh_host: local ? null : field("#t3Ssh") || null,
    environment_id: local ? null : env.environment_id || field("#t3EnvId") || null, project: field("#t3Project") || null };
}
const t3CanRun = t => t.kind === "local" ? T.installed : !!t.ssh_host;
const t3Handles = () => $("#t3Scope").value ? [$("#t3Scope").value] : D.findings.map(f => f.handle);
function note(kind, html) { $("#t3Note").innerHTML = (kind ? I[kind](15) : "") + `<div>${html}</div>`; }
function t3Hint() {
  const t = t3Target();
  if (T.error) return note("wait", esc(T.error));
  if (t3CanRun(t)) return note("", t.kind === "local" ? "Runs t3 on this computer. The prompt goes in on stdin." : `Runs t3 on ${esc(t.ssh_host)} over SSH. The host must accept your key without a password prompt.`);
  if (t.kind === "local") return note("wait", "T3 Code is optional, and the t3 command is not installed here. Copy the prompt for any agent, open it as a draft, or pick Custom and give an SSH host.");
  note("wait", t3Existing() ? "Without an SSH host, Ashline can only open a draft. Links need the environment ID and a thread ID. You press send in T3 Code."
    : "Without an SSH host, Ashline can only open a draft. A new-thread link cannot choose the environment, so pick it in T3 Code before you send.");
}
function t3Layout() {
  const env = t3Env(), t = t3Target(), old = t3Existing();
  $("#t3Custom").hidden = env.kind !== "custom";
  $("#t3SshRow").hidden = env.kind === "local";
  $("#t3TreeRow").hidden = old;
  const box = $("#t3Threads");
  box.hidden = !old;
  if (old) box.innerHTML = !t3CanRun(t) ? `<label class="f">Thread ID<input class="field" id="t3ThreadId" value="${esc(T.thread || "")}" autocomplete="off" spellcheck="false"></label>`
    : `<div class="threads">${T.threads === null ? '<p class="none">Loading threads…</p>' : T.threads.map((x, i) => `<label class="opt"><input type="radio" name="t3thread" value="${i}" ${x.thread_id === T.thread ? "checked" : ""} ${x.waiting_for_input ? "disabled" : ""}><b>${esc(x.title)}<span>${x.waiting_for_input ? "needs input" : esc(x.status)}</span></b><p>${esc(x.thread_id)}${x.waiting_for_input ? " · answer its question in T3 Code first" : ""}</p></label>`).join("") || '<p class="none">No threads found in this project.</p>'}</div>`;
  $("#t3Send").disabled = T.sending || !T.prompt || !t3CanRun(t) || (old && !T.thread);
  $("#t3Send").innerHTML = T.sending ? I.spin + "Sending…" : "Send to T3 Code";
}
async function t3Refresh(threadsToo) {
  const turn = ++T.turn, t = t3Target();
  T.error = null;
  const q = new URLSearchParams(Object.entries(t).filter(([, v]) => v));
  t3Handles().forEach(h => q.append("handle", h));
  if (threadsToo) { T.thread = null; T.threads = null; }
  t3Layout(); t3Hint();
  if (threadsToo && t3Existing() && t3CanRun(t)) {
    try { const data = await api("/api/t3/threads?" + q); if (turn !== T.turn) return; T.threads = data.threads; }
    catch (e) { if (turn !== T.turn) return; T.threads = []; T.error = e.message; }
  }
  if (t3Existing() && T.thread) {
    q.set("thread_id", T.thread);
    const known = (T.threads || []).find(x => x.thread_id === T.thread);
    if (known && known.environment_id && t.kind !== "local") q.set("environment_id", known.environment_id);
  }
  try {
    const data = await api("/api/t3/prompt?" + q);
    if (turn !== T.turn) return;
    T.prompt = data.prompt;
    $("#t3Prompt").textContent = data.prompt;
    $("#t3Badge").innerHTML = I.pass(13) + `Leak Guard: ${data.raw_secrets} raw secrets`;
    $("#t3Badge").hidden = false;
    $("#t3Link").href = data.deep_link;
  } catch (e) {
    if (turn !== T.turn) return;
    T.prompt = ""; T.error = e.message;
    $("#t3Prompt").textContent = ""; $("#t3Badge").hidden = true; $("#t3Link").removeAttribute("href");
  }
  t3Layout(); t3Hint();
}
async function openT3(handle, from) {
  if (S.busy) return;
  Object.assign(T, { from, threads: null, thread: null, prompt: "", error: null, sending: false, installed: false });
  $("#t3Scope").innerHTML = D.findings.map(f => `<option value="${esc(f.handle)}">${esc(f.handle)} · ${esc(nameOf(f))}</option>`).join("") + (D.findings.length > 1 ? `<option value="">All ${D.findings.length} findings</option>` : "");
  $("#t3Scope").value = handle;
  T.environments = [{ kind: "local", label: "This computer" }];
  $("#t3Env").innerHTML = '<option value="0">This computer</option>';
  $("#t3Prompt").textContent = ""; $("#t3Badge").hidden = true;
  note("", "Looking for T3 Code environments…"); t3Layout();
  $("#t3").showModal();
  try {
    const data = await api("/api/t3/environments");
    T.installed = data.t3_installed; T.project = data.project;
    T.environments = [...data.environments, { kind: "custom", label: "Custom…" }];
    $("#t3Env").innerHTML = T.environments.map((e, i) => `<option value="${i}">${esc(e.label)}${e.status ? ` (${esc(e.status)})` : ""}</option>`).join("");
    $("#t3Project").value = data.project;
    await t3Refresh(true);
    if (data.error && !T.error) note("wait", `Linked environments could not be listed. ${esc(data.error)}`);
  } catch (e) { T.error = e.message; t3Hint(); }
}
async function sendT3() {
  const t = t3Target(), old = t3Existing();
  T.sending = true; t3Layout(); note("", "Sending…");
  try {
    const r = await api("/api/t3/send", { ...t, handles: t3Handles(), thread_id: old ? T.thread : null, worktree: old ? null : field("#t3Tree") || null });
    if (r.deep_link) $("#t3Link").href = r.deep_link;
    if (r.sent) note("pass", `<b>${r.delivery === "queued" ? "Queued as the thread's next turn" : "Sent to T3 Code"}</b> <span class="mono">${esc(r.thread_id)}</span>. Revoking the key is still up to you.`);
    else note("fail", `<b>Not sent.</b> ${esc(r.reason)} You can copy the prompt or open it as a draft instead.`);
  } catch (e) { note("fail", `<b>Not sent.</b> ${esc(e.message)}`); }
  T.sending = false; t3Layout();
}

/* ---------- events ---------- */
document.addEventListener("click", e => {
  Object.values(menus).forEach(m => { if (!m.root.contains(e.target)) m.close(); });
  const t = e.target.closest("[data-view],[data-item],[data-copy],[data-prompt],[data-t3],#dismiss,#apply");
  if (!t) return;
  if (t.id === "dismiss") { S.error = null; render(); } else if (t.id === "apply") apply();
  else if (t.dataset.prompt) copyPrompt(t.dataset.prompt, t.id);
  else if (t.dataset.t3) openT3(t.dataset.t3, t.id); else if (t.dataset.view) go(+t.dataset.view);
  else if (t.dataset.item) pick(+t.dataset.item); else copy(t.dataset.copy);
});
$("#gate").addEventListener("click", () => go(3));
$("#runSweep").addEventListener("click", runSweep);
$("#runCheck").addEventListener("click", runCheck);
$("#rescan").addEventListener("click", rescan);
/* ---------- rewriter ---------- */
/* One dropdown lists the common models under each provider. Picking one sets its provider and model ID. */
function buildRewriter() {
  const opt = (value, label) => '<option value="' + esc(value) + '">' + esc(label) + '</option>';
  $("#rewriter").innerHTML = opt("", DETERMINISTIC)
    + D.model_catalog.map(g => '<optgroup label="' + esc(g.label) + '">' + g.models.map(m => opt(g.id + "|" + m.id, m.label)).join("") + '</optgroup>').join("")
    + '<optgroup label="Custom / Local">' + opt(CUSTOM, "Custom model ID (OpenAI-compatible / Ollama / other)...") + '</optgroup>';
  $("#rewriter").value = "";
  $("#customProvider").innerHTML = D.providers.map(p => opt(p.id, p.label)).join("");
  $("#customProvider").value = "openai-compatible";
}
function readRewriter() {
  const value = $("#rewriter").value;
  S.custom = value === CUSTOM;
  if (!value) { S.provider = ""; S.model = ""; }
  else if (S.custom) { S.provider = $("#customProvider").value; S.model = $("#modelId").value.trim(); }
  else { [S.provider, S.model] = value.split("|"); }
}
async function rewriterChanged() {
  readRewriter(); render();
  await inspect();
}
$("#rewriter").addEventListener("change", rewriterChanged);
$("#customProvider").addEventListener("change", () => { $("#baseUrl").value = ""; rewriterChanged(); });
$("#modelId").addEventListener("change", rewriterChanged);
$("#baseUrl").addEventListener("change", rewriterChanged);
$("#t3Close").addEventListener("click", () => $("#t3").close());
$("#t3Send").addEventListener("click", sendT3);
$("#t3Copy").addEventListener("click", async () => {
  if (!T.prompt) return;
  const ok = await copyText(T.prompt);
  $("#t3Copy").textContent = ok ? "Copied" : "Copy failed";
  setTimeout(() => { $("#t3Copy").textContent = "Copy prompt"; }, 1500);
});
$("#t3").addEventListener("close", () => { T.turn++; if (T.from) document.getElementById(T.from)?.focus({ preventScroll: true }); });
$("#t3").addEventListener("change", e => {
  const id = e.target.id;
  if (id === "t3Tree") return;
  if (e.target.name === "t3thread") { T.thread = T.threads[+e.target.value].thread_id; t3Refresh(false); return; }
  if (id === "t3ThreadId") { T.thread = field("#t3ThreadId") || null; t3Refresh(false); return; }
  if (id === "t3Env") $("#t3Project").value = t3Env().kind === "local" ? T.project : "";
  t3Refresh(id !== "t3Scope");
});
$(".tabs").addEventListener("keydown", e => {
  const d = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
  if (d) { e.preventDefault(); go((S.view - 1 + d + 3) % 3 + 1); $("#tab" + S.view).focus(); }
});
document.addEventListener("keydown", e => {
  if (!D || $("#t3").open || e.metaKey || e.ctrlKey || e.altKey || e.target.closest("input,select,textarea")) return;
  const map = { 1: () => go(1), 2: () => go(2), 3: () => go(3), j: () => pick(S.sel + 1), k: () => pick(S.sel - 1),
    v: () => menus.vault.open(), m: () => $("#rewriter").focus(), s: runSweep, c: runCheck };
  const action = map[e.key.toLowerCase()];
  if (action && !(e.repeat && !/^[jk]$/i.test(e.key))) { e.preventDefault(); action(); }
});

/* ---------- start ---------- */
(async () => {
  try {
    [D, R] = await Promise.all([api("/api/state"), api("/api/receipt")]);
  } catch (e) {
    $("#error").hidden = false; $("#error").textContent = e.message;
    return;
  }
  S.vault = D.default_vault;
  document.querySelectorAll(".bar .sel").forEach(buildMenu);
  buildRewriter();
  render();
  if (!D.preview) await quietPreview();
  inspect();
})();
