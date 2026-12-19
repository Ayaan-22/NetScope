"use strict";

const views = {
  overview: {
    alt: "NetScope overview with scan totals, severity filters, and an open ports table",
    caption: "See the selected target, summary metrics, and open ports in one report.",
  },
  evidence: {
    alt: "The NetScope evidence drawer showing service details and an unverified CVE match",
    caption: "Inspect the observed service, version, and banner. NetScope labels unverified CVE matches so you can review them in context.",
  },
  breakdown: {
    alt: "Three NetScope charts summarizing CVE severity, services, and port risk scores",
    caption: "Compare severity, services, and port risk. In the app, chart tooltips show counts and flag unverified candidates.",
  },
};

const tabList = document.querySelector(".preview-tabs");
const tabs = [...tabList.querySelectorAll('[role="tab"]')];
const preview = document.querySelector("#preview-pane");
const screenshot = document.querySelector("#preview-image");
const screenshotLink = document.querySelector("#preview-full");
const description = document.querySelector("#preview-description");

function selectTab(tab) {
  const { preview: view } = tab.dataset;
  const path = "./assets/" + view + "-control-center.webp";
  for (const option of tabs) {
    option.setAttribute("aria-selected", String(option === tab));
    option.tabIndex = option === tab ? 0 : -1;
  }
  preview.setAttribute("aria-labelledby", tab.id);
  screenshot.src = path;
  screenshot.alt = views[view].alt;
  screenshotLink.href = path;
  screenshotLink.setAttribute("aria-label", `Open full size for the ${tab.textContent} screenshot (new tab)`);
  description.textContent = views[view].caption;
}

preview.setAttribute("role", "tabpanel");
preview.setAttribute("aria-labelledby", tabs[0].id);
tabList.hidden = false;
for (const tab of tabs) tab.addEventListener("click", () => selectTab(tab));
tabList.addEventListener("keydown", (event) => {
  const index = tabs.indexOf(event.target);
  if (index < 0) return;
  const destination = {
    Home: 0,
    End: tabs.length - 1,
    ArrowLeft: (index + tabs.length - 1) % tabs.length,
    ArrowRight: (index + 1) % tabs.length,
  }[event.key];
  if (destination === undefined) return;
  event.preventDefault();
  selectTab(tabs[destination]);
  tabs[destination].focus();
});

const checksum = document.querySelector("#checksum");
const digest = document.querySelector("#release-digest");
const copyButton = document.querySelector("#copy-digest");
const copyStatus = document.querySelector("#copy-status");

function openLinkedChecksum() {
  if (location.hash === "#checksum") checksum.open = true;
}

openLinkedChecksum();
window.addEventListener("hashchange", openLinkedChecksum);
document.querySelector("#checksum-jump").addEventListener("click", () => { checksum.open = true; });
copyButton.hidden = false;
copyButton.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(digest.textContent.trim());
    copyStatus.textContent = "SHA-256 copied.";
  } catch {
    const range = document.createRange();
    range.selectNodeContents(digest);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    copyStatus.textContent = "SHA-256 selected. Use Ctrl+C to copy it.";
  }
});

const canvas = document.querySelector("#network-map");
const context = canvas.getContext("2d");
const motion = matchMedia("(prefers-reduced-motion: reduce)");
const hub = { x: 300, y: 189 };
const peers = [
  { x: 107, y: 217, label: "GATEWAY" },
  { x: 158, y: 121, label: "WORKSTATION" },
  { x: 230, y: 88 },
  { x: 381, y: 94 },
  { x: 456, y: 145, label: "HTTPS :443", port: true },
  { x: 511, y: 218 },
  { x: 445, y: 273, label: "SSH :22", port: true },
  { x: 353, y: 307 },
  { x: 246, y: 315 },
  { x: 174, y: 270 },
];
let visible = false;
let frame = 0;
let displayWidth = 600;

function line(x1, y1, x2, y2, color, width = 1) {
  context.strokeStyle = color;
  context.lineWidth = width;
  context.beginPath();
  context.moveTo(x1, y1);
  context.lineTo(x2, y2);
  context.stroke();
}

function polygon(points, fill, stroke) {
  context.beginPath();
  context.moveTo(...points[0]);
  for (const point of points.slice(1)) context.lineTo(...point);
  context.closePath();
  context.fillStyle = fill;
  context.fill();
  context.strokeStyle = stroke;
  context.stroke();
}

function draw(time = 0) {
  context.setTransform(canvas.width / 600, 0, 0, canvas.height / 388, 0, 0);
  context.clearRect(0, 0, 600, 388);
  const labelColor = "#a9cdb2";
  const tint = context.createLinearGradient(35, 0, 565, 0);
  tint.addColorStop(0, "#84be9512");
  tint.addColorStop(0.5, "#84be9547");
  tint.addColorStop(1, "#84be9512");
  for (let index = -12; index <= 12; index += 1) {
    const x = 300 + index * 53;
    line(x - 410, 32, x + 410, 420, tint);
    line(x - 410, 420, x + 410, 32, tint);
  }
  context.lineWidth = 1;
  for (const radius of [91, 144, 205]) {
    context.beginPath();
    context.ellipse(300, 214, radius, radius * .46, 0, 0, Math.PI * 2);
    context.strokeStyle = "#abd58c33";
    context.stroke();
  }

  context.font = '600 13px "Cascadia Mono", Consolas, monospace';
  context.textAlign = "center";
  peers.forEach((peer, index) => {
    const tone = peer.port ? "#ffd384" : "#9fc9a8";
    line(hub.x, hub.y, peer.x, peer.y, peer.port ? "#e7bf796c" : "#adcda771");
    const fraction = (time * .00038 + index * .163) % 1;
    context.beginPath();
    context.arc(hub.x + (peer.x - hub.x) * fraction, hub.y + (peer.y - hub.y) * fraction, 2.2, 0, Math.PI * 2);
    context.fillStyle = peer.port ? "#ffd384" : "#c2ef90";
    context.fill();
    context.lineWidth = 1;
    polygon([[peer.x, peer.y - 7], [peer.x + 9, peer.y], [peer.x, peer.y + 7], [peer.x - 9, peer.y]], tone, tone);
    polygon([[peer.x, peer.y - 4], [peer.x + 5, peer.y], [peer.x, peer.y + 4], [peer.x - 5, peer.y]], "#19281e", "#19281e");
    if (peer.label && displayWidth >= 435) {
      context.fillStyle = peer.port ? "#ffd384" : labelColor;
      context.fillText(peer.label, peer.x, peer.y + 25);
    }
  });

  const glow = context.createRadialGradient(300, 191, 10, 300, 191, 104);
  glow.addColorStop(0, "#c6ff698a");
  glow.addColorStop(.45, "#9be45f2e");
  glow.addColorStop(1, "#b0f56c00");
  context.fillStyle = glow;
  context.fillRect(190, 75, 220, 230);
  context.lineWidth = 1.4;
  polygon([[300, 180], [347, 157], [347, 196], [300, 221]], "#476b34", "#9fca68");
  polygon([[253, 157], [300, 180], [300, 221], [253, 196]], "#273f25", "#a8d471");
  polygon([[300, 134], [347, 157], [300, 180], [253, 157]], "#b8e67c", "#e7ffc1");
  polygon([[300, 145], [325, 157], [300, 169], [275, 157]], "#64894a", "#f1ffcf");
  polygon([[300, 152], [310, 157], [300, 162], [290, 157]], "#eaffc4", "#eaffc4");
  context.fillStyle = "#e6ffc1";
  context.font = '700 17px "Cascadia Mono", Consolas, monospace';
  context.fillText("NETSCOPE", 300, 248);
}

function render(time) {
  draw(time);
  if (visible && !motion.matches) frame = requestAnimationFrame(render);
}

function syncAnimation() {
  cancelAnimationFrame(frame);
  if (visible && !motion.matches) frame = requestAnimationFrame(render);
  else draw();
}

if (context) {
  new ResizeObserver(() => {
    displayWidth = canvas.getBoundingClientRect().width;
    const density = Math.min(devicePixelRatio, 2);
    canvas.width = Math.max(1, Math.round(displayWidth * density));
    canvas.height = Math.max(1, Math.round(canvas.width * 388 / 600));
    draw();
  }).observe(canvas);
  new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    syncAnimation();
  }).observe(canvas);
  motion.addEventListener("change", syncAnimation);
}
