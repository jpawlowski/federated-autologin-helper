// The options page.
//
// Two jobs: let someone in an unmanaged browser configure a server, and show plainly what
// each server can see. The second matters as much as the first — the browser enforces the
// permission boundary, and this page is where a person can find out what it currently is.

import { readManaged } from "../common/browser.js";
import { servers, addServer, removeServer, allChoices, forgetChoice, forgetAllChoices }
  from "../background/servers.js";
import { policyFor, refusedPatterns } from "../background/policy-sync.js";
import { granted, missing, request } from "../background/permissions.js";

const $ = (id) => document.getElementById(id);

async function render() {
  const managed = await readManaged();
  $("managed-notice").hidden = !(managed.servers?.length > 0 || managed.killSwitch);

  const configured = await servers();
  renderServers(configured);

  const hosts = await collectHosts(configured);
  await renderSites(hosts);
  await renderRefused(configured);
  await renderChoices();
}

function renderServers(configured) {
  const body = $("servers").querySelector("tbody");
  body.replaceChildren();

  if (configured.length === 0) {
    body.append(row([cell("No servers configured. Nothing will happen until one is added.", "empty")]));
    $("add-server").open = true;
    return;
  }

  for (const server of configured) {
    const label = document.createElement("td");
    label.append(server.label ?? server.url);
    if (server.managed) label.append(" ", pill("set by policy"));

    const actions = document.createElement("td");
    actions.className = "actions";
    if (!server.managed) {
      const remove = document.createElement("button");
      remove.className = "secondary";
      remove.textContent = "Remove";
      remove.addEventListener("click", async () => {
        await removeServer(server.url);
        await render();
      });
      actions.append(remove);
    }

    body.append(row([label, cell(server.url, "mono"), actions]));
  }
}

async function collectHosts(configured) {
  const hosts = new Map();
  for (const server of configured) {
    const policy = await policyFor(server);
    for (const entry of policy?.entries ?? []) {
      const existing = hosts.get(entry.host) ?? [];
      existing.push(server.label ?? server.url);
      hosts.set(entry.host, existing);
    }
  }
  return hosts;
}

async function renderSites(hosts) {
  const body = $("sites").querySelector("tbody");
  body.replaceChildren();

  if (hosts.size === 0) {
    body.append(row([cell("None. The extension is inactive everywhere.", "empty")]));
    $("grant-row").hidden = true;
    return;
  }

  const names = [...hosts.keys()];
  const allowed = new Set(await granted(names));

  for (const [host, sources] of hosts) {
    const status = allowed.has(host)
      ? pill("access allowed")
      : pill("access not yet allowed", "pill-warn");
    body.append(row([cell(host, "mono"), cell(sources.join(", ")), tdWith(status)]));
  }

  const outstanding = await missing(names);
  $("grant-row").hidden = outstanding.length === 0;
  $("grant").onclick = async () => {
    // The browser prompts here. This is the point at which the set of readable sites can
    // grow, and it is deliberately the only one.
    await request(outstanding);
    await render();
  };
}

async function renderRefused(configured) {
  const refused = await refusedPatterns();
  const body = $("refused").querySelector("tbody");
  body.replaceChildren();

  let any = false;
  for (const server of configured) {
    for (const entry of refused[server.id] ?? []) {
      any = true;
      body.append(row([
        cell(String(entry.host ?? "(empty)"), "mono"),
        cell(server.label ?? server.url),
        cell(entry.reason),
      ]));
    }
  }
  $("refused-section").hidden = !any;
}

async function renderChoices() {
  const choices = await allChoices();
  const body = $("choices").querySelector("tbody");
  body.replaceChildren();

  const entries = Object.entries(choices);
  if (entries.length === 0) {
    body.append(row([cell("None remembered.", "empty")]));
    return;
  }

  for (const [host, serverId] of entries) {
    const actions = document.createElement("td");
    actions.className = "actions";
    const forget = document.createElement("button");
    forget.className = "secondary";
    forget.textContent = "Ask again";
    forget.addEventListener("click", async () => {
      await forgetChoice(host);
      await renderChoices();
    });
    actions.append(forget);

    body.append(row([cell(host, "mono"), cell(serverId, "mono"), actions]));
  }
}

function row(cells) {
  const tr = document.createElement("tr");
  tr.append(...cells);
  return tr;
}

function cell(text, className) {
  const td = document.createElement("td");
  if (className) td.className = className;
  td.textContent = text;
  return td;
}

function tdWith(node) {
  const td = document.createElement("td");
  td.append(node);
  return td;
}

function pill(text, extra) {
  const span = document.createElement("span");
  span.className = extra ? `pill ${extra}` : "pill";
  span.textContent = text;
  return span;
}

$("add-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = new FormData(event.target);
  await addServer({
    url: String(form.get("url")).trim(),
    issuer: String(form.get("issuer")).trim(),
    clientId: String(form.get("clientId")).trim(),
    label: String(form.get("label") ?? "").trim() || undefined,
  });
  event.target.reset();
  await render();
});

$("forget-all").addEventListener("click", async () => {
  await forgetAllChoices();
  await renderChoices();
});

render();
