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
const S = { view: 1, sel: 0, vault: null, busy: null, error: null, copied: null, agreed: [] };
const VAULT_KEPT = "Ashline does not rewrite .env because it is the local vault. Replace the value there after you rotate the key.";
const vaultName = id => D.vaults.find(v => v.id === id).label;
const isPending = () => !!D.preview && !D.preview.applied;
// .env is left alone only while it is the vault.
const keptInEnv = f => f.in_vault_file && S.vault === "local";
// Once every key is out of the code, the vault is the one that holds them.
const vaultSettled = () => !D.findings.some(f => f.in_working_tree);
const fixable = () => D.findings.some(f => f.in_working_tree && !keptInEnv(f));
const clock = (iso, second) => iso ? new Date(iso).toLocaleTimeString([], { hour: "numeric", minute: "2-digit", second }) : "";
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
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
const consoleLink = f => f.console_url ? ext(f.console_url, bare(f.console_url)) : "Your Provider's Console";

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
    else if (kind === "@") { const h = line("hunk", "", "", "Unchanged lines hidden"); L += h; R += h; }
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
const nameOf = f => f.env_var || cap(keyName(f.provider));
const PROVIDERS = { openai: "OpenAI", github: "GitHub", gitlab: "GitLab", aws: "AWS", private: "Private Key", generic: "Unknown Provider" };
const cap = text => text ? text[0].toUpperCase() + text.slice(1) : "";
const providerName = id => PROVIDERS[id] || cap(id);
/* "Leaked GitHub key", but "Leaked private key" and "Leaked key". */
const keyName = id => ({ private: "private key", generic: "key" })[id] || `${providerName(id)} key`;
const answer = code => code ? `HTTP ${code}` : "No Answer";
/* Why Ashline sends a key to nobody. */
const SKIPPED = {
  no_check: "Ashline has no check for this provider",
  aws_pair: "Ashline needs both halves of the AWS key to check it",
  kind: "Ashline cannot check this kind of key",
  issuer: "Ashline does not send this key, because it cannot tell who issued it",
};
/* The last check left this key out, because the user did not tick it. */
const heldBack = f => !!D.checked_at && !f.old_key_status && !f.check_skipped;
function statusOf(f) {
  if (f.old_key_status === "live") return ["fail", "Old Key Still Live"];
  if (f.old_key_status === "revoked") {
    if (f.new_key_status === "live") return ["pass", "Old Key Revoked, New Key Works"];
    if (f.new_key_status === "revoked") return ["fail", "Old Key Revoked, New Key Rejected"];
    return ["pass", "Old Key Revoked"];
  }
  if (f.old_key_status === "unknown") return ["wait", `Not Proven Revoked (${answer(f.old_http_code)})`];
  if (heldBack(f)) return ["wait", "Not Checked: You Did Not Send It"];
  if (D.checked_at) return ["wait", f.check_skipped === "issuer" ? "Not Checked: Can't Tell Who Issued This Key" : "Could Not Be Checked"];
  if (f.encoded_in_file) return ["wait", "Fix by Hand"];
  if (f.replaced) return ["wait", "Replaced, Not Checked Yet"];
  return f.in_working_tree ? ["wait", "Still in the Code"] : ["wait", "Only in Git History"];
}

/* ---------- handoff buttons ---------- */
/* Copying the prompt always works. T3 Code is offered only where t3 is installed. */
const promptBtn = (id, f) => `<button class="btn sm" id="${esc(id)}" data-prompt="${esc(f.handle)}" title="Copy a redacted cleanup prompt for any coding agent">${S.copied === id ? I.check + "Copied" : I.copy + "Copy Prompt for Agent"}</button>`;
const t3Btn = (id, f) => `<button class="btn sm" id="${esc(id)}" data-t3="${esc(f.handle)}">${I.send}Send to T3 Code</button>`;

/* ---------- view 1 ---------- */
function progress() {
  const left = D.summary.in_working_tree, hand = D.findings.filter(f => f.encoded_in_file).length, fixed = D.findings.filter(f => f.replaced && !f.encoded_in_file && !f.in_working_tree).length;
  return left || hand ? [fixed && `${fixed} fixed`, left && `${left} still in the code`, hand && `${hand} to fix by hand`].filter(Boolean).join(", ") : "none left in the code";
}
function renderSide() {
  const f = D.findings[S.sel];
  const list = D.findings.map((x, n) => {
    const [k, t] = statusOf(x);
    return `<button class="item" id="item${n}" data-item="${n}" aria-current="${n === S.sel}">
      <span class="nm">${esc(nameOf(x))}</span><span class="id">${esc(x.handle)}</span>
      <span class="full t2 mono">${esc(providerName(x.provider))} · ${esc(x.file_path)}:${x.line}</span>
      <span class="full st ${k}">${I[k](13)}${esc(t)}</span></button>`;
  }).join("");
  const step = (k, title, body) => `<li class="step">${I[k](16)}<div><b>${title}</b>${body}</div></li>`;
  const old = f.old_key_status, fresh = f.new_key_status, done = !f.encoded_in_file && (f.replaced || !f.in_working_tree);
  const stored = f.replaced || (f.env_var && !f.in_working_tree);
  const steps = [
    step(done ? "pass" : "todo", f.encoded_in_file ? "Replace the Encoded Copy by Hand" : f.replaced ? "Replaced in Code" : done ? "Not in the Current Code" : keptInEnv(f) ? (D.vault_file_tracked ? "Committed .env File" : "Kept in .env (Local Vault)") : "Replace in Code",
      `<p>${esc(f.file_path)}, line ${f.line}${keptInEnv(f) && !done ? (D.vault_file_tracked ? ". Untrack it: git rm --cached .env" : ". " + VAULT_KEPT) : ""}</p>`),
    step(stored ? "pass" : "todo", stored ? "Old Value Stored in Vault" : f.env_var ? "Old Value Goes to the Vault" : "Old Value Is Not in the Vault", `<p>${f.env_var ? `${esc(vaultName(stored ? D.vault : S.vault))}, as ${esc(f.env_var)}` : f.encoded_in_file ? "Ashline only stores keys that it replaces" : "It is no longer in the code, so nothing needs it"}</p>`),
    step(old === "revoked" ? "pass" : old === "live" ? "fail" : old ? "wait" : "todo",
      old === "revoked" ? "Old Key Revoked" : old === "live" ? '<span class="fail">Old Key Still Live</span>' : old ? "Not Proven Revoked" : "Revoke the Old Key",
      `<p>${old ? `Provider answered ${answer(f.old_http_code)}` : f.check_skipped ? SKIPPED[f.check_skipped] : "Then click Check Keys if you want proof"}</p>${consoleLink(f)}`),
    step(fresh === "live" ? "pass" : fresh === "revoked" ? "fail" : "todo",
      fresh === "live" ? "New Key Works" : fresh === "revoked" ? "New Key Rejected" : "Put the New Key in the Vault",
      `<p>${fresh && fresh !== "unknown" ? `Provider answered ${answer(f.new_http_code)}` : f.env_var ? `Replace the old value of ${esc(f.env_var)}` : "Ashline does not know its entry, so it cannot check the new key"}</p>`)
  ].join("");
  $("#side").innerHTML = `
    <div class="side-h"><h2>${plural(D.summary.total, "Leaked Key")} Found</h2><p>Scanned at ${clock(D.scanned_at)} · ${progress()}</p></div>
    ${list}
    <ol class="steps"><h2>Progress for ${esc(f.handle)}</h2>${steps}</ol>
    <div class="hist"><b>Git History Still Has ${D.findings.length === 1 ? "This Key" : "These Keys"}</b>Rewriting code does not remove a secret from past commits. Revoking the key is what kills it. To clean the history as well, use ${ext("https://github.com/newren/git-filter-repo", "git-filter-repo")} or ${ext("https://rtyley.github.io/bfg-repo-cleaner/", "BFG Repo-Cleaner")}.</div>`;
}
/* What is true for the chosen key now, and what to do next: icon, title, text. */
const B = html => `<b>${html}</b>`;
function situation(f) {
  const p = D.preview, file = p && p.files.find(x => x.handles.includes(f.handle)), where = `<span class="mono">${esc(f.file_path)}</span>`;
  const vault = v => v === "local" ? ".env" : esc(vaultName(v)), on = f.console_url ? ` on ${esc(providerName(f.provider))}` : " with the company that issued it";
  const found = `Ashline already scanned your commits and found this key in ${where}, line ${f.line}.`;
  if (f.in_working_tree) {
    if (keptInEnv(f)) return D.vault_file_tracked
      ? ["wait", "This .env File Is Committed", "It is also the local vault, so Ashline does not rewrite it. Untrack it with git rm --cached .env."]
      : ["wait", "Kept in .env (Local Vault)", VAULT_KEPT];
    if (S.busy === "sweep") return ["wait", "This Key Is in Your Code", `${found} Preparing the fix…`];
    if (file && p.applied) return ["fail", "This Key Is Still in Your Code", `Ashline could not take it out of ${where}. Check that the file can be written, then click Preview Fix.`];
    if (file) return ["wait", file.withheld ? "This Key Is in Your Code. The Fix Is Ready." : "This Key Is in Your Code. Here Is the Fix.",
      `${found} Apply Fix moves it into ${vault(p.vault)}${p.files.length > 1 ? ` and changes ${p.files.length} files in one go` : ""}. ${B("Nothing has been changed yet.")}`];
    if (S.vault !== "local") return ["wait", "This Key Is in Your Code", `${found} Preview Fix first looks in ${vault(S.vault)}, which may ask you to sign in. ${B("Nothing has been changed yet.")}`];
    return ["wait", "This Key Is in Your Code", `${found} Click Preview Fix to see the change. ${B("Nothing has been changed yet.")}`];
  }
  if (f.encoded_in_file) {
    const fixed = D.findings.filter(x => x.replaced && !x.encoded_in_file).length;
    return ["wait", fixed ? `Ashline Fixed ${plural(fixed, "Key")}. This One You Need to Fix by Hand.` : "You Need to Fix This Key by Hand",
      `${where} holds this key in an encoded form, such as base64, which Ashline does not rewrite. Open the file, replace the value with an environment variable, then click Rescan.`];
  }
  if (f.old_key_status === "revoked") return ["pass", "The Old Key Is Revoked", f.new_key_status === "live" ? "The new key works, so this one is done."
    : f.new_key_status === "revoked" ? `The new key in ${vault(D.vault)} was rejected. Replace ${esc(f.env_var)} there, then click Check Keys.`
    : f.env_var ? `If your program still needs a key, put a new one in ${vault(D.vault)} as ${esc(f.env_var)}.` : "Nothing in the current code uses it."];
  const next = f.check_skipped ? `${SKIPPED[f.check_skipped]}. Revoke it${on}.` : `Revoke it${on}, then come back and click Check Keys.`;
  if (f.old_key_status === "live") return ["fail", "The Old Key Still Works", `Changing the code does not revoke a key. ${next}`];
  if (f.old_key_status === "unknown") return ["wait", "The Old Key Is Not Proven Revoked", `${unknownWhy(f)}. ${next}`];
  if (f.env_var) return ["wait", "The Key Is Out of Your Code. It May Still Work.", `The old value was stored in ${vault(D.vault)} as ${esc(f.env_var)}. ${next}`];
  return ["wait", "This Key Is Only in Your Git History", `It is not in the current files, but anyone with a copy of the repository can still find it. ${next}`];
}
const revokeBtn = f => f.console_url && !f.in_working_tree && !f.encoded_in_file && f.old_key_status !== "revoked"
  ? `<a class="btn" id="revoke" href="${esc(f.console_url)}" target="_blank" rel="noopener noreferrer">${I.send}Revoke It on ${esc(providerName(f.provider))}</a>` : "";
/* With no before and after to show, the lines that read the variable now. Asked for again whenever the state changes. */
let C = null;
function loadCode(f) {
  if (C && C.state === D && C.handle === f.handle) return;
  const mine = C = { state: D, handle: f.handle };
  api("/api/code?" + new URLSearchParams({ handle: f.handle })).catch(() => ({ rows: [], problem: "failed" })).then(r => {
    if (C !== mine) return;
    Object.assign(mine, r, { ready: true });
    if (S.view === 1) render();
  });
}
function currentCode(f) {
  const pane = (title, text) => `<div class="empty pane"><h2>${title}</h2><p>${text}</p></div>`, where = `<span class="mono">${esc(f.file_path)}</span>`;
  if (!f.env_var) return pane("No Code to Show", "This key is not in the current files, and Ashline did not store it, so there is no line to point to.");
  // Here the new key takes the place of the old one, so there is no lookup to show.
  if (f.in_vault_file) return "";
  loadCode(f);
  if (!C.ready) return "";
  if (C.rows.length) return `<div class="diff one"><div class="side-b"><div class="c-head"><b>Current Code</b>The marked line reads the key from the environment.</div><div class="code" tabindex="0" aria-label="Current code">${diffHTML(C.rows)[1]}</div></div></div>`;
  return {
    gone: pane("The File Is Gone", `${where} is no longer in the repository folder.`),
    withheld: pane("Code Withheld", `Leak Guard found a key in another encoding in ${where}, so the code is not shown. Open the file yourself to review it.`),
    not_found: pane("Line Not Found", `No line in ${where} reads ${esc(f.env_var)} now. The code may have been moved or changed.`),
  }[C.problem] || pane("Code Not Shown", `Ashline could not read ${where}. It may be a link, a binary file or larger than 5 MB.`);
}
function renderDetail() {
  const f = D.findings[S.sel], p = D.preview;
  const file = p && p.files.find(x => x.handles.includes(f.handle));
  let main = "";
  if (file && file.withheld) main = `<div class="empty pane"><h2>Diff Withheld</h2><p>Leak Guard found a key in another encoding in this file, so the diff is not shown. Open the file yourself to review it.</p></div>`;
  else if (file) {
    const [L, R] = diffHTML(file.rows);
    main = `<div class="diff"><div class="side-a"><div class="c-head"><b>Before</b>The key was written in the file. Hidden here too.</div><div class="code" tabindex="0" aria-label="Code before">${L}</div></div>
      <div class="side-b"><div class="c-head"><b>After</b>${p.applied ? "Written to disk" : "Not written yet"}</div><div class="code" tabindex="0" aria-label="Code after">${R}</div></div></div>`;
  } else if (!f.in_working_tree && !f.encoded_in_file) main = currentCode(f);
  else if (p && p.files.length) main = `<div class="empty pane"><h2>No Before and After for This Key</h2><p>Pick another key on the left to see its change.</p></div>`;
  const warnings = (p && p.warnings || []).filter(w => w.startsWith(f.handle + " "));
  const [icon, title, text] = situation(f);
  $("#detail").innerHTML = `
    <div class="d-head"><h1>${esc(nameOf(f))}</h1><span class="t2">Leaked ${esc(keyName(f.provider))} in <span class="mono">${esc(f.file_path)}:${f.line}</span></span><div class="d-act">${promptBtn("promptOpen", f)}${D.t3_installed ? t3Btn("t3Open", f) : ""}</div></div>
    <div class="now">${I[icon](18)}<div><h2>${title}</h2><p>${text}</p>${revokeBtn(f)}</div></div>
    ${warnings.map(w => `<div class="banner wait"><strong>Check by Hand</strong><p>${esc(w)}</p></div>`).join("")}${p && p.applied && p.run_command ? `<div class="banner wait"><strong>Next Step</strong><p>Run your app with: <span class="mono">${esc(p.run_command)}</span></p></div>` : ""}${main}`;
}

/* ---------- view 2 ---------- */
const cell = (status, code, missing) => {
  if (!status) return `<span class="res t3">${I.todo()}${missing}</span>`;
  const k = { revoked: "pass", live: "fail" }[status] || "wait";
  const word = { revoked: "Revoked", live: "Still Live" }[status] || "Unknown";
  return `<span class="res ${k}">${I[k]()}<span class="mono">${code ? "HTTP " + code : "No Answer"}</span>${word}</span>`;
};
function newCell(f) {
  const asked = D.check_log.some(e => e.handle === f.handle && e.key === "new");
  if (!f.new_key_status || (f.new_key_status === "unknown" && !asked)) return `<span class="res t3">${I.todo()}Not Replaced Yet</span>`;
  const k = { live: "pass", revoked: "fail" }[f.new_key_status] || "wait";
  return `<span class="res ${k}">${I[k]()}<span class="mono">${f.new_http_code ? "HTTP " + esc(f.new_http_code) : "No Answer"}</span>${{ live: "Works", revoked: "Rejected" }[f.new_key_status] || "Unknown"}</span>`;
}
/* Why an old key counts as unknown. */
function unknownWhy(f) {
  const code = f.old_http_code;
  if (!code) return "The provider did not answer. Try again";
  if (code === 429) return "Rate limited. Try again later";
  if (code >= 500) return "The provider had an error. Try again later";
  if (code === 403) return "Can mean a missing permission, not a dead key";
  if (code === 401 && f.provider === "github") return "Could belong to another GitHub server";
  return "This answer does not prove the key is dead";
}
function renderChecks() {
  const checked = !!D.checked_at, live = D.summary.live, unproven = D.findings.filter(f => f.old_key_status !== "revoked" && f.old_key_status !== "live").length;
  const title = S.busy === "check" ? "Asking Each Provider About Its Keys" : !checked ? "Keys Have Not Been Checked Yet"
    : live ? `${plural(live, "Old Key")} Still ${live === 1 ? "Works" : "Work"}` : unproven ? `${plural(unproven, "Old Key")} Not Proven Revoked` : "All Old Keys Are Revoked";
  const alive = D.findings.filter(f => f.old_key_status === "live"), names = [...new Set((live ? alive : D.findings).map(f => providerName(f.provider)))];
  const one = names.length === 1 && (alive[0] || D.findings[0]).console_url ? names[0] : "";
  const next = !checked ? sendable().length ? "This check is optional. Ashline shows where each key would go, and you pick the ones to send." : "Ashline cannot check any of these keys, so it sends none."
    : live ? `Revoke ${live === 1 ? "it" : "them"}${one ? ` on ${esc(one)}` : " with the provider"}, then click Check Keys again.`
    : unproven ? "The Result column says why. Revoke each key, then click Check Keys again."
    : D.summary.in_working_tree ? "They no longer work, but they are still in your code. Go to Findings to take them out."
    : `${one ? esc(one) : "The providers"} no longer ${one ? "accepts" : "accept"} ${D.findings.length === 1 ? "the old key" : "the old keys"}. Commit your fix and .ashline/receipt.json for the PR Gate.`;
  const rows = D.findings.map(f => {
    const [k, t] = checked && !heldBack(f) ? statusOf(f) : ["todo", "Not Checked"], bad = f.old_key_status === "live";
    const why = f.check_skipped ? SKIPPED[f.check_skipped]
      : heldBack(f) ? "You did not tick it, so it was not sent" : f.old_key_status === "unknown" ? unknownWhy(f) : bad ? "Revoke it, then check again" : "";
    return `<tr><td data-label="Leaked Key"><span class="top"><b class="mono b500">${esc(nameOf(f))}</b><span class="mono t3">${esc(f.handle)}</span></span><span class="sub">${esc(providerName(f.provider))}</span></td>
      <td data-label="Old Key" class="${bad ? "bad" : ""}">${cell(f.old_key_status, f.old_http_code, "Not Checked")}</td><td data-label="New Key">${newCell(f)}</td>
      <td data-label="Result" class="${bad ? "bad" : ""}"><span class="res ${k === "todo" ? "t3" : k}">${I[k]()}${f.verified ? "Verified" : bad ? "Unrevoked Key" : k === "todo" ? "Not Checked" : f.old_key_status === "revoked" ? esc(t) : "Not Proven"}</span><span class="sub">${why}</span></td>
      <td data-label="Where to Revoke It"><div class="act"><div><span class="top">${consoleLink(f)}</span><span class="sub">Rotate and revoke here</span></div>${D.t3_installed ? t3Btn("t3Row" + f.handle, f) : promptBtn("promptRow" + f.handle, f)}</div></td></tr>`;
  }).join("");
  const log = D.check_log.map(e => {
    const f = D.findings.find(x => x.handle === e.handle), status = f && f[e.key + "_key_status"];
    const k = !e.http_code || status === "unknown" ? "wait" : (status === "live") === (e.key === "new") ? "pass" : "fail";
    return `<div class="${k === "fail" ? "bad" : ""}"><span class="t3">${esc(clock(e.at, "2-digit"))}</span><span>${esc(e.handle)}</span><span>${e.key === "new" ? "New" : "Old"} Key</span><span class="${k}">${esc(e.http_code || "No Answer")} ${esc(cap(status))}</span><span class="t3">${e.ms === null ? "" : e.ms + " ms"}</span><span>${esc(e.method)} ${esc(e.url)}</span></div>`;
  }).join("");
  $("#v2").innerHTML = `
    <div class="v-head"><div><h1>${title}</h1><p>${next}</p></div>
      <span class="t3 nowrap">${checked ? `Last checked ${clock(D.checked_at)}` : ""}</span></div>
    ${D.receipt_written === false ? `<div class="notice">${I.wait()}<p><b>Receipt not updated.</b> ${plural(D.summary.in_working_tree, "key")} still in the code. Fix the code, then check again to sign a new receipt.</p></div>` : ""}
    <div class="cols">
      <div class="box t-box"><div class="b-h"><h2>Results</h2><button class="q" id="keyBtn" popovertarget="key" aria-label="What the Results Mean">?</button></div><table id="checks"><colgroup><col id="w1"><col id="w2"><col id="w3"><col id="w4"><col></colgroup>
        <thead><tr><th scope="col">Leaked Key</th><th scope="col">Old Key</th><th scope="col">New Key</th><th scope="col">Result</th><th scope="col">Where to Revoke It</th></tr></thead><tbody>${rows}</tbody></table></div>
      <div class="box"><div class="b-h"><h2>Requests Made</h2><span class="t3">Every request that sent a key, and where it went. Read-only, over HTTPS</span></div><div class="log" tabindex="0" aria-label="Requests Made">${log || '<p class="none">No requests yet.</p>'}</div></div>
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
    $("#v3").innerHTML = `<div class="empty"><h2>No Receipt Yet</h2><p>Click Apply Fix, or click Check Keys once no key is left in the code. Ashline then writes and signs .ashline/receipt.json.</p></div>`;
    return;
  }
  const k = R.gate === "pass" ? "pass" : "fail", valid = R.signature === "valid";
  const notHead = R.receipt && !R.made_for_head ? `<p class="wait">The receipt names commit ${esc(R.receipt.commit_sha)}, and HEAD is ${esc(R.head_commit)}. The PR Gate does not compare them.</p>` : "";
  $("#v3").innerHTML = `
    <div class="rc"><div class="p-h"><h2 class="mono">${esc(R.path)}</h2>${R.receipt ? copyBtn("copyJson", "Copy JSON") : ""}</div>
      <div class="json" tabindex="0" aria-label="Receipt file">${R.receipt ? receiptText().trimEnd().split("\n").map((l, i) => `<div class="${/"old_key_status": "live"/.test(l) ? "bad" : ""}"><span>${i + 1}</span><span>${paintJSON(l)}</span></div>`).join("") : '<p class="none">The receipt could not be read.</p>'}</div>
      <div class="rc-f">${I[valid ? "pass" : "fail"](16)}<p><b>Signature ${esc(R.signature[0].toUpperCase() + R.signature.slice(1))}.</b> ${valid ? "Any edit breaks it. " : "Do not trust its contents. "}The file holds fingerprints, never keys.</p></div></div>
    <div class="pr"><div class="p-h"><h2>Pull Request Preview</h2><span class="t3">What the PR Gate reports if you commit this receipt</span></div>
      <div class="pr-b">
        <div class="box ck-box"><div class="ck-h">${I[k](22)}<div><h2>PR Gate: ${k === "pass" ? "PASS" : "BLOCKED"}</h2><p>${k === "pass" ? "Every old key in this receipt is revoked." : plural(R.errors.length, "reason") + " below."}</p>${notHead}</div></div>
          ${R.errors.map(e => `<div class="ck">${I.fail()}<span>${esc(e)}</span></div>`).join("")}</div>
        <div class="box"><div class="cm-h"><span class="av"><img src="/static/logo.svg" width="14" height="14" alt=""></span><b class="b500">PR Comment</b>${copyBtn("copyMd", "Copy Comment")}</div><div class="md">${markdownHTML(R.comment)}</div></div>
      </div></div>`;
}

/* ---------- what leaves this computer ---------- */
/* The user agrees to each key by itself. A key that is found later was not agreed to, so the page asks again. */
const sendable = () => D.findings.length ? D.check_plan.keys : [];
const agreed = () => sendable().every(k => S.agreed.includes(k.id));
const listed = items => items.length > 1 ? `${items.slice(0, -1).join(", ")} and ${items.at(-1)}` : items[0] || "";
const hostList = hosts => listed(hosts.map(h => `<b class="mono">${esc(h)}</b>`));
/* Which key it is and where it was found, for one or more findings that share it. */
function keyLabel(findings) {
  const names = [...new Set(findings.map(nameOf))], places = [...new Set(findings.map(f => `${f.file_path}:${f.line}`))];
  return `<b class="mono">${esc(names.join(", "))}</b><small>${esc(providerName(findings[0].provider))} · <span class="mono">${esc(places.slice(0, 2).join(", "))}</span>${places.length > 2 ? ` and ${places.length - 2} more` : ""}</small>`;
}
const ticks = () => [...document.querySelectorAll("#askKeys [data-key]")];
function askChanged() {
  const n = ticks().filter(t => t.checked).length, all = $("#askAll");
  $("#askSend").disabled = !n;
  $("#askSend").textContent = n ? `Send ${plural(n, "Key")} and Check` : "Send and Check";
  if (all) { all.checked = n === ticks().length; all.indeterminate = n > 0 && !all.checked; }
}
function askToSend() {
  const keys = sendable(), one = keys.length === 1, skipped = D.findings.filter(f => f.check_skipped);
  $("#askTitle").textContent = one ? `Send 1 Key to ${providerName(keys[0].provider)}?` : "Which Keys Do You Want to Send?";
  $("#askKeys").innerHTML = `<legend>${one ? "If you tick this key, it will leave your computer" : "Each key you tick will leave your computer"}, over HTTPS, to the address shown.</legend>
    ${one ? "" : `<label class="all"><input type="checkbox" id="askAll"><span>Select All ${keys.length} Keys</span></label>`}
    ${keys.map(k => `<label><input type="checkbox" data-key="${esc(k.id)}"${S.agreed.includes(k.id) ? " checked" : ""}><span>${keyLabel(D.findings.filter(f => k.handles.includes(f.handle)))}<span class="to">Goes to ${hostList(k.hosts)}</span></span></label>`).join("")}`;
  $("#askSkipped").innerHTML = skipped.length ? `<h3>Not Sent to Anyone</h3>${skipped.map(f => `<div>${keyLabel([f])}<span class="to">${SKIPPED[f.check_skipped]}.</span></div>`).join("")}` : "";
  $("#askNotes").innerHTML = [...D.check_plan.details, "This check is optional. Everything else works without it. Nothing is sent until you click Send."].map(n => `<li>${esc(n)}</li>`).join("");
  askChanged();
  $("#ask").showModal();
  $("#askKeys input").focus();
}

/* ---------- shell ---------- */
function renderShell() {
  $("#repo").innerHTML = `<b>${esc(D.repo)}</b><i>·</i>commit ${esc(D.commit)}`;
  document.title = `Ashline · ${D.repo}`;
  $("#foot").textContent = `Ashline ${D.version}`;
  document.querySelectorAll(".tab").forEach(t => {
    const on = +t.dataset.view === S.view;
    t.setAttribute("aria-selected", on); t.tabIndex = on ? 0 : -1;
  });
  [1, 2, 3].forEach(n => { $("#v" + n).hidden = n !== S.view; });
  const [k, word] = { pass: ["pass", "PASS"], blocked: ["fail", "BLOCKED"] }[D.gate] || ["wait", "No Receipt"];
  $("#gate").className = "gate k-" + k;
  $("#gate").innerHTML = `${I[k]()}<span>PR Gate</span>${word}`;
  if (vaultSettled()) S.vault = D.vault;
  Object.values(menus).forEach(m => m.label());
  // A choice made while an action runs would not be the one that action uses.
  $("#btnVault").disabled = !!S.busy || vaultSettled();
  $("#keyV").hidden = vaultSettled();
  $("#btnVault").title = vaultSettled() ? "Every key is out of the code, so there is nothing left to store." : "Where the old values are stored";
  const face = (id, name, idle, busyText, icon, off) => {
    const b = $(id);
    b.disabled = !!S.busy || off; b.classList.toggle("busy", S.busy === name);
    b.innerHTML = S.busy === name ? I.spin + busyText : icon + idle;
  };
  const pending = isPending(), applying = S.busy === "apply";
  face("#rescan", "scan", "Rescan", "Scanning…", "", false);
  // Apply Fix writes what the Findings tab shows. Preview Fix is only for a fix that is not shown yet.
  const files = pending || applying ? D.preview.files.length : 0;
  if (pending && S.view !== 1) face("#fix", "apply", "Review Fix", "", I.scan, false);
  else if (files) face("#fix", "apply", files === 1 ? "Apply Fix" : `Apply Fix (${files} Files)`, "Applying…", I.check, false);
  else face("#fix", "sweep", "Preview Fix", "Preparing Fix…", I.scan, false);
  $("#fix").hidden = !(files || fixable());
  $("#keyS").hidden = !!files || !fixable();
  $("#fix").title = pending ? "Rewrite the files, store the old values in the vault and sign a receipt." : "Show the change. Nothing is written until you apply it.";
  $("#cancel").hidden = !pending || D.preview.auto; $("#cancel").disabled = !!S.busy;
  face("#runCheck", "check", "Check Keys", "Checking…", I.play, !D.findings.length);
  // The next step stands out.
  $("#fix").classList.toggle("main", fixable());
  const allRevoked = D.findings.every(f => f.old_key_status === "revoked");
  $("#runCheck").classList.toggle("main", !fixable() && !allRevoked);
  $("#error").hidden = !S.error;
  if (S.error) $("#error").innerHTML = `${I.fail(16)}<strong>Error</strong><p>${esc(S.error)}</p><button class="btn sm" id="dismiss">Dismiss</button>`;
  const live = D.findings.filter(f => f.old_key_status === "live");
  $("#live-key").hidden = !live.length;
  if (live.length) $("#live-key").innerHTML = `${I.fail(16)}<strong>Unrevoked Key: ${esc(live.map(f => f.handle).join(", "))} (Old Key Still Live)</strong><p>The provider still accepts ${live.length === 1 ? "this key" : "these keys"}. Changing the code does not revoke a key.</p>`;
}
function render() {
  const id = document.activeElement && document.activeElement.id;
  renderShell();
  S.sel = Math.min(S.sel, Math.max(0, D.findings.length - 1));
  if (!D.findings.length && S.view !== 3) {
    const empty = `<div class="empty"><h2>No Known Key Patterns Found</h2><p>This does not prove there are none. gitleaks looks for known key formats and for names such as api_key, so an unusual key can be missed. You can add your own rules in .gitleaks.toml.</p><p>Only commits are scanned here. Use ashline scan --staged for staged changes.</p></div>`;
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
    await settling;
    D = await work();
    R = await api("/api/receipt");
    if (done) say(done);
  } catch (e) {
    S.error = e.message;
    // A step can fail after an earlier one was done, so show what is true now.
    try { [D, R] = await Promise.all([api("/api/state"), api("/api/receipt")]); } catch { /* the first error says enough */ }
  }
  S.busy = null; render();
}
let previewedAt = 0;
const preview = auto => run("sweep", () => api("/api/sweep/preview", { vault: S.vault, auto }), "Preview ready").then(() => { previewedAt = Date.now(); });
const runPreview = () => {
  if (S.busy || isPending() || !fixable()) return;
  S.view = 1;
  return preview(false);
};
/* The local vault is only a file, so its preview needs no click. Other vaults can ask the user to sign in. */
async function autoPreview() {
  if (S.busy || D.preview || !fixable() || S.vault !== "local") return;
  const before = S.error;
  await preview(true);
  // Looking again can show that nothing is left to fix, which is no error.
  if (S.error && !fixable()) S.error = null;
  S.error = S.error || before;
  render();
}
const runCheck = () => {
  if (S.busy || !D.findings.length) return;
  if (!agreed()) { askToSend(); return; }
  check();
};
const check = () => {
  S.view = 2;
  run("check", () => api("/api/check", { vault: S.vault, agreed_keys: S.agreed }), "Check done");
};
const apply = async () => {
  await run("apply", () => {
    if (!isPending()) throw new Error("The vault changed, so the preview was dropped. Preview the fix again.");
    return api("/api/sweep/apply", { plan_id: D.preview.plan_id });
  }, "Fix applied");
  // A file changed since the preview, so show the fix for the file as it is now.
  if (S.error) await autoPreview();
};
const cancel = () => run("cancel", () => api("/api/sweep/cancel", {}), "Preview dropped");
/* The change is on the Findings tab, so it is applied only from there. A double click must not apply it. */
const runFix = () => {
  if (!isPending()) runPreview();
  else if (S.view !== 1) { go(1); previewedAt = Date.now(); }
  else if (Date.now() - previewedAt > 700) apply();
};
const rescan = async () => {
  await run("scan", () => api("/api/scan", {}), "Scan done");
  if (!S.error) await autoPreview();
};
/* Runs only while 1Password is the choice. Nothing waits for it, and a preview checks by itself. */
async function checkVault() {
  const vault = S.vault;
  if (vault !== "1password") return;
  let r;
  try { r = await api("/api/vault?" + new URLSearchParams({ vault })); } catch (e) { r = { vaults: D.vaults, problem: e.message }; }
  D.vaults = r.vaults;
  if (r.problem && S.vault === vault) { S.error = r.problem; render(); }
}
/* A preview belongs to the vault it was made with, so another choice drops it. */
let settling = Promise.resolve();
function choiceChanged() {
  S.error = null; render();
  settling = settling.then(async () => {
    if (!isPending()) return;
    try { D = await api("/api/sweep/cancel", {}); } catch (e) { S.error = e.message; }
    render();
  });
  settling.then(autoPreview);
  checkVault();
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
  try { await copyAs(id, (await api("/api/t3/prompt?" + new URLSearchParams({ handle, vault: S.vault }))).prompt); }
  catch (e) { S.error = e.message; render(); }
}

/* ---------- selectors ---------- */
const menus = {};
function buildMenu(root) {
  const key = root.dataset.sel, btn = $("button", root), ul = $("ul", root);
  const options = () => D.vaults;
  const chosenAt = () => Math.max(0, options().findIndex(o => o.id === S[key]));
  const label = () => { $(".val", btn).textContent = options()[chosenAt()].label; };
  let cur = 0;
  const show = i => { const n = ul.children.length; cur = (i + n) % n; [...ul.children].forEach((li, j) => li.classList.toggle("cur", j === cur)); ul.setAttribute("aria-activedescendant", `${key}-${cur}`); };
  const step = i => { show(i); ul.children[cur].scrollIntoView({ block: "nearest" }); };
  const close = back => { if (ul.hidden) return; ul.hidden = true; btn.setAttribute("aria-expanded", "false"); if (back) btn.focus(); };
  const open = () => {
    if (btn.disabled) return;
    Object.values(menus).forEach(m => m.close());
    ul.innerHTML = options().map((o, i) => `<li role="option" id="${key}-${i}" data-i="${i}" aria-selected="${o.id === S[key]}">${esc(o.label)} <small>${esc(cap(o.note || ""))}</small>${I.check}</li>`).join("");
    ul.hidden = false; btn.setAttribute("aria-expanded", "true"); step(chosenAt()); ul.focus();
  };
  const choose = i => {
    const chosen = options()[i].id, changed = chosen !== S[key];
    S[key] = chosen; close(true);
    if (changed) choiceChanged();
  };
  btn.addEventListener("click", () => ul.hidden ? open() : close(true));
  btn.addEventListener("keydown", e => { if (e.key === "ArrowDown") { e.preventDefault(); open(); } });
  ul.addEventListener("click", e => { const li = e.target.closest("li"); if (li) choose(+li.dataset.i); });
  ul.addEventListener("mousemove", e => { const li = e.target.closest("li"); if (li && +li.dataset.i !== cur) show(+li.dataset.i); });
  ul.addEventListener("keydown", e => {
    e.stopPropagation();
    if (e.key === "ArrowDown") step(cur + 1); else if (e.key === "ArrowUp") step(cur - 1);
    else if (e.key === "Enter" || e.key === " ") choose(cur); else if (e.key === "Escape") close(true);
    else if (e.key === "Tab") { close(true); return; } else return;
    e.preventDefault();
  });
  menus[key] = { open, close, label, root };
}

/* ---------- Send to T3 Code ---------- */
const T = { opened: 0, environments: [], project: "", threads: null, thread: null, prompt: "", sending: false, from: null, turn: 0, error: null };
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
/* Hidden while there is nothing to say. */
function note(kind, html) { $("#t3Note").hidden = !html; $("#t3Note").innerHTML = (kind ? I[kind](15) : "") + `<div>${html}</div>`; }
function t3Hint() {
  const t = t3Target();
  if (T.error) return note("wait", esc(T.error));
  if (t3CanRun(t)) return note("", t.kind === "local" ? "" : `Sends the prompt to T3 Code on ${esc(t.ssh_host)} over SSH. The host must accept your key without a password prompt.`);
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
    : `<div class="threads">${T.threads === null ? '<p class="none">Loading threads…</p>' : T.threads.map((x, i) => `<label class="opt"><input type="radio" name="t3thread" value="${i}" ${x.thread_id === T.thread ? "checked" : ""} ${x.waiting_for_input ? "disabled" : ""}><b>${esc(x.title)}<span>${x.waiting_for_input ? "Needs Input" : esc(cap(x.status))}</span></b><p>${esc(x.thread_id)}${x.waiting_for_input ? " · answer its question in T3 Code first" : ""}</p></label>`).join("") || '<p class="none">No threads found in this project.</p>'}</div>`;
  $("#t3Send").disabled = T.sending || !T.prompt || !t3CanRun(t) || (old && !T.thread);
  $("#t3Send").innerHTML = T.sending ? I.spin + "Sending…" : "Send to T3 Code";
}
async function t3Refresh(threadsToo) {
  const turn = ++T.turn, t = t3Target();
  // A list that was still loading is dropped by this newer turn, so ask again.
  threadsToo = threadsToo || (t3Existing() && T.threads === null);
  T.error = null;
  const q = new URLSearchParams({ ...Object.fromEntries(Object.entries(t).filter(([, v]) => v)), vault: S.vault });
  t3Handles().forEach(h => q.append("handle", h));
  if (threadsToo) { T.threads = null; if (t3CanRun(t)) T.thread = null; }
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
    $("#t3Badge").innerHTML = I.pass(13) + `Leak Guard: ${data.raw_secrets} Raw Secrets`;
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
  const opened = ++T.opened;
  $("#t3Link").removeAttribute("href");
  Object.assign(T, { from, threads: null, thread: null, prompt: "", error: null, sending: false, installed: false });
  $("#t3Scope").innerHTML = D.findings.map(f => `<option value="${esc(f.handle)}">${esc(f.handle)} · ${esc(nameOf(f))}</option>`).join("") + (D.findings.length > 1 ? `<option value="">All ${D.findings.length} findings</option>` : "");
  $("#t3Scope").value = handle;
  T.environments = [{ kind: "local", label: "This Computer" }];
  $("#t3Env").innerHTML = '<option value="0">This Computer</option>';
  $("#t3Prompt").textContent = ""; $("#t3Badge").hidden = true;
  note("", ""); t3Layout();
  $("#t3").showModal();
  try {
    const data = await api("/api/t3/environments");
    if (opened !== T.opened) return;
    T.installed = data.t3_installed; T.project = data.project;
    T.environments = [...data.environments, { kind: "custom", label: "Custom…" }];
    $("#t3Env").innerHTML = T.environments.map((e, i) => `<option value="${i}">${esc(e.label)}${e.status ? ` (${esc(cap(e.status))})` : ""}</option>`).join("");
    $("#t3Project").value = data.project;
    await t3Refresh(true);
    if (data.error && !T.error) note("wait", `Linked environments could not be listed. ${esc(data.error)}`);
  } catch (e) { T.error = e.message; t3Hint(); }
}
async function sendT3() {
  const t = t3Target(), old = t3Existing(), opened = T.opened;
  T.sending = true; t3Layout(); note("", "Sending…");
  try {
    const r = await api("/api/t3/send", { ...t, vault: S.vault, handles: t3Handles(), thread_id: old ? T.thread : null, worktree: old ? null : field("#t3Tree") || null });
    // The dialog is about another finding by now.
    if (opened !== T.opened) return;
    if (r.deep_link) $("#t3Link").href = r.deep_link;
    if (r.sent) note("pass", `<b>${r.delivery === "queued" ? "Queued as the Thread's Next Turn" : "Sent to T3 Code"}</b> <span class="mono">${esc(r.thread_id)}</span>. Revoking the key is still up to you.`);
    else note("fail", `<b>Not sent.</b> ${esc(r.reason)} You can copy the prompt or open it as a draft instead.`);
  } catch (e) { if (opened !== T.opened) return; note("fail", `<b>Not sent.</b> ${esc(e.message)}`); }
  T.sending = false; t3Layout();
}

/* ---------- events ---------- */
document.addEventListener("click", e => {
  Object.values(menus).forEach(m => { if (!m.root.contains(e.target)) m.close(); });
  const t = e.target.closest("[data-view],[data-item],[data-copy],[data-prompt],[data-t3],#dismiss");
  if (!t) return;
  if (t.id === "dismiss") { S.error = null; render(); }
  else if (t.dataset.prompt) copyPrompt(t.dataset.prompt, t.id);
  else if (t.dataset.t3) openT3(t.dataset.t3, t.id); else if (t.dataset.view) go(+t.dataset.view);
  else if (t.dataset.item) pick(+t.dataset.item); else copy(t.dataset.copy);
});
$("#gate").addEventListener("click", () => go(3));
$("#fix").addEventListener("click", runFix);
// Holding Enter clicks a button again and again.
$("#fix").addEventListener("keydown", e => { if (e.repeat) e.preventDefault(); });
$("#cancel").addEventListener("click", cancel);
$("#key").addEventListener("toggle", e => {
  if (e.newState !== "open") return;
  const at = $("#keyBtn").getBoundingClientRect(), box = $("#key");
  box.style.left = Math.max(12, Math.min(at.left, innerWidth - box.offsetWidth - 12)) + "px";
  box.style.top = Math.max(12, Math.min(at.bottom + 8, innerHeight - box.offsetHeight - 12)) + "px";
});
$("#runCheck").addEventListener("click", runCheck);
$("#askKeys").addEventListener("change", e => {
  if (e.target.id === "askAll") ticks().forEach(t => { t.checked = e.target.checked; });
  askChanged();
});
for (const id of ["#askClose", "#askCancel"]) $(id).addEventListener("click", () => $("#ask").close());
$("#askSend").addEventListener("click", () => {
  const chosen = ticks().filter(t => t.checked).map(t => t.dataset.key);
  if (!chosen.length) return;
  S.agreed = chosen;
  $("#ask").close();
  check();
});
$("#rescan").addEventListener("click", rescan);
$("#t3Close").addEventListener("click", () => $("#t3").close());
$("#t3Send").addEventListener("click", sendT3);
$("#t3Copy").addEventListener("click", async () => {
  if (!T.prompt) return;
  const ok = await copyText(T.prompt);
  $("#t3Copy").textContent = ok ? "Copied" : "Copy Failed";
  setTimeout(() => { $("#t3Copy").textContent = "Copy Prompt"; }, 1500);
});
$("#t3").addEventListener("close", () => { T.turn++; if (T.from) document.getElementById(T.from)?.focus({ preventScroll: true }); });
$("#t3").addEventListener("change", e => {
  const id = e.target.id;
  if (id === "t3Tree") return;
  if (e.target.name === "t3thread") { T.thread = T.threads[+e.target.value].thread_id; t3Refresh(false); return; }
  if (id === "t3ThreadId") { T.thread = field("#t3ThreadId") || null; t3Refresh(false); return; }
  if (id === "t3Env") T.thread = null;
  if (id === "t3Env") $("#t3Project").value = t3Env().kind === "local" ? T.project : "";
  t3Refresh(id !== "t3Scope");
});
$(".tabs").addEventListener("keydown", e => {
  const d = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
  if (d) { e.preventDefault(); go((S.view - 1 + d + 3) % 3 + 1); $("#tab" + S.view).focus(); }
});
document.addEventListener("keydown", e => {
  if (!D || $("#t3").open || $("#ask").open || e.metaKey || e.ctrlKey || e.altKey || e.target.closest("input,select,textarea")) return;
  const map = { 1: () => go(1), 2: () => go(2), 3: () => go(3), j: () => pick(S.sel + 1), k: () => pick(S.sel - 1),
    v: () => menus.vault.open(), s: runPreview, c: runCheck };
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
  S.vault = D.vault;
  document.querySelectorAll(".bar .sel").forEach(buildMenu);
  render();
  autoPreview();
  if (D.default_vault === "1password" && !vaultSettled()) checkVault();
})();
