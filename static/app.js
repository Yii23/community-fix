const $ = id => document.getElementById(id);
const LABELS = { open: "Open", in_progress: "In progress", resolved: "Resolved" };
let state = { csrf: "", user: null };

function el(tag, text, attrs = {}) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text; // textContent prevents XSS
  Object.assign(node, attrs);
  return node;
}

async function api(path, method = "GET", body) {
  const res = await fetch("/api/" + path, {
    method,
    headers: { "Content-Type": "application/json", "X-CSRF-Token": state.csrf },
    body: body && JSON.stringify(body),
  });
  const data = res.status === 204 ? null : await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || "Something went wrong. Please try again.");
  return data;
}

// Run an action, show any error, then refresh the list.
async function run(action) {
  $("message").textContent = "";
  try { await action(); await loadIssues(); }
  catch (e) { $("message").textContent = e.message; $("message").scrollIntoView({ block: "nearest" }); }
}

function setSession(me) {
  state = me;
  $("auth").hidden = !!me.user;
  $("auth").open = false;
  $("report").hidden = !me.user;
  $("account").replaceChildren();
  if (me.user) {
    const out = el("button", "Log out", { className: "alt", onclick: () => run(async () => setSession(await api("logout", "POST"))) });
    $("account").append(el("span", me.user.name + (me.user.is_admin ? " (admin) " : " ")), out);
  }
}

function card(issue) {
  const box = el("article");
  box.append(
    el("h3", issue.title),
    el("small", `${issue.category} · ${issue.location} · ${issue.author} · ${issue.created_at}`),
    el("p", issue.description));
  const row = el("div", undefined, { className: "row" });
  row.append(el("button", `▲ ${issue.votes}`, {
    className: issue.voted ? "" : "alt", ariaLabel: "Upvote",
    onclick: () => run(() => api(`issues/${issue.id}/vote`, "POST")),
  }));
  if (state.user?.is_admin) {
    const select = el("select", undefined, { ariaLabel: "Set status" });
    for (const [value, label] of Object.entries(LABELS)) select.append(el("option", label, { value }));
    select.value = issue.status;
    select.onchange = () => run(() => api(`issues/${issue.id}`, "PATCH", { status: select.value }));
    row.append(select);
  } else row.append(el("strong", LABELS[issue.status]));
  if (issue.can_delete) row.append(el("button", "Delete", {
    className: "alt",
    onclick: () => confirm("Delete this report?") && run(() => api(`issues/${issue.id}`, "DELETE")),
  }));
  box.append(row);
  return box;
}

let latest = 0;
async function loadIssues() {
  const request = ++latest;
  const data = await api("issues?" + new URLSearchParams(new FormData($("filters"))));
  if (request !== latest) return; // ignore stale search results
  $("issues").replaceChildren(...data.issues.map(card));
  if (!data.issues.length) $("issues").append(el("p", "No reports found."));
  $("stats").replaceChildren(...Object.keys(LABELS).map(key => {
    const count = data.stats[key];
    const box = el("div", LABELS[key], { className: "stat" });
    box.prepend(el("b", count));
    return box;
  }));
}

$("auth-form").onsubmit = e => {
  e.preventDefault();
  const action = e.submitter?.value || "login";
  run(async () => {
    setSession(await api(action, "POST", Object.fromEntries(new FormData(e.target))));
    e.target.reset();
  });
};
$("report-form").onsubmit = e => {
  e.preventDefault();
  run(async () => {
    await api("issues", "POST", Object.fromEntries(new FormData(e.target)));
    e.target.reset();
    $("report").open = false;
  });
};
$("filters").oninput = () => run(async () => {});
$("filters").onsubmit = e => e.preventDefault();

run(async () => {
  const me = await api("me");
  setSession(me);
  for (const name of me.categories) {
    $("new-category").append(el("option", name));
    $("filter-category").append(el("option", name));
  }
});
