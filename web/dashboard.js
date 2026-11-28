"use strict";

const byId = (id) => document.getElementById(id);
const hostList = byId("hosts");
const refreshButton = byId("refresh");
const idleFilter = byId("only-idle");
const interval = byId("interval");
const dialog = byId("add-dialog");
const addressForm = byId("address-form");
const passwordForm = byId("password-form");
const formError = byId("form-error");
const globalError = byId("global-error");
const dateFormat = new Intl.DateTimeFormat("zh-CN", {
  hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
});
const states = {online: "在线", offline: "离线", error: "错误", partial: "部分可用"};
const expanded = new Set();
let current;
let timer;
let collecting = false;
let queued = false;
let token;
let challenge;
let submitting = false;

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function flash(node, message = "") {
  node.hidden = !message;
  node.textContent = message;
}

function size(bytes) {
  if (bytes == null) return "—";
  const unit = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  let index = 0;
  while (Math.abs(bytes) >= 1024 && index < unit.length - 1) {
    bytes /= 1024;
    index++;
  }
  return `${Number(bytes.toFixed(index ? 1 : 0))} ${unit[index]}`;
}

function badge(level, label) {
  return el("span", `pill ${level}`, label);
}

function meter(label, value, total, display) {
  const block = el("div");
  const line = el("div", "metric-head");
  line.append(el("span", "", label), el("strong", "", display));
  block.append(line);
  if (value != null && total > 0) {
    const track = el("progress");
    track.setAttribute("aria-label", label);
    track.max = total;
    track.value = Math.max(0, Math.min(value, total));
    block.append(track);
  }
  return block;
}

function gpuCard(gpu) {
  const card = el("div", "gpu");
  const header = el("div", "gpu-head");
  header.append(el("strong", "gpu-name", `GPU ${gpu.index ?? "—"} · ${gpu.name}`),
    el("span", "gpu-temp", gpu.temperature == null ? "温度 —" : `${gpu.temperature} °C`));
  const metrics = el("div", "meters");
  const memory = gpu.memory_used == null || gpu.memory_total == null ? "—" :
    `${size(gpu.memory_used * 1048576)} / ${size(gpu.memory_total * 1048576)}`;
  metrics.append(meter("利用率", gpu.utilization, 100, gpu.utilization == null ? "—" : `${gpu.utilization}%`),
    meter("显存", gpu.memory_used, gpu.memory_total, memory));
  card.append(header, metrics);
  return card;
}

function details(id, title, count, rows, defaultOpen = false) {
  const item = el("details", "details");
  item.dataset.key = id;
  const label = el("summary", "", title);
  label.append(el("span", "count", count));
  const list = el("ul", "detail-list");
  list.append(...rows);
  item.append(label, list);
  item.open = expanded.has(id) || (defaultOpen && !expanded.has(`closed:${id}`));
  item.addEventListener("toggle", () => {
    if (!item.isConnected) return;
    expanded.delete(item.open ? `closed:${id}` : id);
    expanded.add(item.open ? id : `closed:${id}`);
  });
  return item;
}

function systemStats(host) {
  const list = el("dl", "system");
  const load = el("div");
  const memory = el("div");
  load.append(el("dt", "", "CPU 负载 · 1 / 5 / 15 分钟"),
    el("dd", "", host.load?.map((item) => item.toFixed(2)).join(" / ") ?? "—"));
  memory.append(el("dt", "", "RAM · 已用 / 总量"),
    el("dd", "", host.ram ? `${size(host.ram.used)} / ${size(host.ram.total)}` : "—"));
  list.append(load, memory);
  return list;
}

function diskRow(disk) {
  const row = el("li");
  const line = el("div", "disk-line");
  const label = {normal: "", warning: " · 预警", critical: " · 严重"}[disk.level];
  line.append(el("strong", "", disk.mount),
    badge(disk.level, `${disk.percent}%${label}`));
  row.append(line, el("p", "storage-note",
    `${disk.device} · 可用 ${size(disk.available)} / 总量 ${size(disk.total)}`));
  return row;
}

function processRow(process, gpus) {
  const row = el("li");
  const line = el("div", "detail-head");
  const gpu = gpus.find((item) => item.uuid === process.gpu_uuid);
  const memory = process.memory_used == null ? "—" : size(process.memory_used * 1048576);
  line.append(el("strong", "mono", `PID ${process.pid ?? "—"} · ${gpu ? `GPU ${gpu.index}` : "GPU —"}`),
    el("span", "", memory));
  row.append(line, el("p", "storage-note", process.name));
  return row;
}

function hostCard(host) {
  const card = el("article", "node");
  const head = el("div", "node-head");
  const name = el("div");
  const badges = el("div", "badges");
  const title = host.label || host.hostname || host.address;
  const address = host.address.includes(":") ? `[${host.address}]` : host.address;
  const endpoint = `${host.user}@${address}:${host.port}`;
  name.append(el("h3", "", title), el("p", "connection",
    host.hostname && title !== host.hostname ? `${host.hostname} · ${endpoint}` : endpoint));
  badges.append(badge(host.state, states[host.state]));
  if (host.idle) badges.append(badge("idle", "疑似空闲"));
  if (host.disks?.some((disk) => disk.level === "critical")) {
    badges.append(badge("critical", "磁盘告急"));
  } else if (host.disks?.some((disk) => disk.level === "warning")) {
    badges.append(badge("warning", "磁盘预警"));
  }
  head.append(name, badges);
  card.append(head);
  const content = el("div", "node-content");
  card.append(content);
  if (host.error) {
    content.append(el("p", "message error", host.error));
    return card;
  }
  if (host.warnings.length) content.append(el("p", "message", host.warnings.join(" ")));
  const gpus = el("div", "gpu-list");
  gpus.append(...host.gpus.map(gpuCard));
  const diskRows = host.disks.length ? host.disks.map(diskRow) : [el("li", "", "磁盘信息不可用")];
  const processRows = host.processes?.length ? host.processes.map((process) => processRow(process, host.gpus)) :
    [el("li", "", host.processes ? "当前未发现 GPU 计算进程" : "进程信息不可用")];
  const key = JSON.stringify([host.address, host.port, host.user]);
  content.append(gpus, systemStats(host),
    details(`${key}/processes`, "GPU 计算进程", host.processes?.length ?? "—", processRows),
    details(`${key}/disks`, "磁盘", host.disks.length, diskRows,
      host.disks.some((disk) => disk.level !== "normal")));
  return card;
}

function render() {
  if (!current) return;
  const hosts = current.hosts;
  const settings = current.settings;
  byId("total").textContent = hosts.length;
  byId("online").textContent = hosts.filter((host) => ["online", "partial"].includes(host.state)).length;
  byId("idle").textContent = hosts.filter((host) => host.idle).length;
  byId("disk-warnings").textContent = hosts.filter((host) => host.disks?.some((disk) => disk.level !== "normal")).length;
  byId("updated").textContent = `上次采集 ${dateFormat.format(new Date(current.updated))}`;
  byId("filter-hint").hidden = !idleFilter.checked;
  byId("filter-hint").textContent =
    `各 GPU 利用率 ≤ ${settings.idle_utilization_percent}% 且显存占用 ≤ ${settings.idle_memory_mib} MiB，且当前无 GPU 计算进程。`;
  const visible = idleFilter.checked ? hosts.filter((host) => host.idle) : hosts;
  const focused = document.activeElement.closest("details")?.dataset.key;
  hostList.replaceChildren(...visible.map(hostCard));
  if (!visible.length) {
    hostList.append(el("p", "empty", hosts.length ? "当前没有疑似空闲的主机。" : "列表为空。使用「添加主机」开始监控。"));
  } else if (focused) {
    [...hostList.querySelectorAll("details")].find((item) => item.dataset.key === focused)
      ?.querySelector("summary").focus({preventScroll: true});
  }
}

async function request(url, body) {
  const options = {cache: "no-store"};
  if (body !== undefined) {
    if (!token) token = (await request("/api/session")).token;
    Object.assign(options, {
      method: "POST",
      headers: {"Content-Type": "application/json", "X-LabManager-Token": token},
      body: JSON.stringify(body),
    });
  }
  let response;
  try {
    response = await fetch(url, options);
  } catch {
    throw new Error("无法访问 LabManager。请确认本机程序仍在运行。");
  }
  const result = await response.json();
  if (!response.ok) {
    if (response.status === 403) token = undefined;
    throw new Error(result.error || "请求失败。");
  }
  return result;
}

function schedule() {
  clearTimeout(timer);
  const delay = Number(interval.value);
  if (delay && !collecting) timer = setTimeout(refresh, delay * 1000);
}

async function refresh(fresh = false) {
  if (collecting) {
    queued ||= fresh;
    return;
  }
  clearTimeout(timer);
  collecting = true;
  refreshButton.disabled = true;
  refreshButton.textContent = "刷新中…";
  hostList.setAttribute("aria-busy", "true");
  try {
    current = await request(fresh ? "/api/dashboard?fresh=1" : "/api/dashboard");
    flash(globalError);
    render();
  } catch (error) {
    flash(globalError, error.message);
    if (!current) {
      hostList.replaceChildren();
      byId("updated").textContent = "等待采集";
    }
  } finally {
    collecting = false;
    refreshButton.disabled = false;
    refreshButton.textContent = "立即刷新";
    hostList.setAttribute("aria-busy", "false");
    if (queued) {
      queued = false;
      void refresh(true);
    } else {
      schedule();
    }
  }
}

function showAddress() {
  challenge = undefined;
  flash(formError);
  addressForm.hidden = false;
  passwordForm.hidden = true;
  passwordForm.reset();
  addressForm.elements.address.focus();
}

function busy(value) {
  submitting = value;
  for (const field of dialog.querySelectorAll("button, input")) field.disabled = value;
}

byId("add-host").addEventListener("click", () => {
  addressForm.reset();
  dialog.showModal();
  showAddress();
});
byId("close-dialog").addEventListener("click", () => dialog.close());
byId("back").addEventListener("click", showAddress);
dialog.addEventListener("cancel", (event) => {
  if (submitting) event.preventDefault();
});
dialog.addEventListener("close", () => passwordForm.reset());

addressForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const fields = Object.fromEntries(new FormData(addressForm));
  fields.port = Number(fields.port);
  busy(true);
  flash(formError);
  try {
    const prepared = await request("/api/hosts/prepare", fields);
    challenge = prepared.challenge;
    byId("fingerprint").textContent = `${prepared.algorithm} · ${prepared.fingerprint}`;
    addressForm.hidden = true;
    passwordForm.hidden = false;
  } catch (error) {
    flash(formError, error.message);
  } finally {
    busy(false);
    if (challenge) passwordForm.elements.confirmed.focus();
  }
});

passwordForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const field = passwordForm.elements.password;
  const password = field.value;
  field.value = "";
  busy(true);
  flash(formError);
  try {
    await request("/api/hosts", {challenge, password, confirmed: passwordForm.elements.confirmed.checked});
    idleFilter.checked = false;
    dialog.close();
    void refresh(true);
  } catch (error) {
    flash(formError, error.message);
  } finally {
    busy(false);
    if (dialog.open) field.focus();
  }
});

refreshButton.addEventListener("click", () => void refresh(true));
idleFilter.addEventListener("change", render);
interval.addEventListener("change", schedule);
void refresh();
