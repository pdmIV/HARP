// Run with node tests/test_web_ui.js. No browser, server, or lab access required.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

function element() {
  return {
    value: "", textContent: "", dataset: {}, children: [], handlers: {}, open: false, opens: 0,
    attributes: {}, style: {setProperty(name, value) { this[name] = value; }},
    classList: {add() {}, remove() {}, toggle() {}},
    addEventListener(name, fn) { this.handlers[name] = fn; },
    removeEventListener(name, fn) { if (this.handlers[name] === fn) delete this.handlers[name]; },
    querySelector() { return null; },
    get firstChild() { return this.children[0]; },
    setAttribute(name, value) { this.attributes[name] = value; }, append(...nodes) { this.children.push(...nodes); },
    insertBefore(node, before) {
      const old = this.children.indexOf(node); if (old >= 0) this.children.splice(old, 1);
      const index = before ? this.children.indexOf(before) : this.children.length;
      this.children.splice(index, 0, node);
    },
    removeChild(node) { this.children.splice(this.children.indexOf(node), 1); },
    replaceChildren(...nodes) { this.replacements = (this.replacements || 0) + 1; this.children = nodes; },
    showModal() { this.open = true; this.opens++; },
    close() { if (this.open) { this.open = false; this.handlers.close?.(); } }
  };
}
const html = fs.readFileSync("web/index.html", "utf8");
const nodes = new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(x => [x[1], element()]));
const liveIndicator = element();
const document = {
  getElementById(id) { assert(nodes.has(id), `Missing HTML element: ${id}`); return nodes.get(id); },
  addEventListener() {},
  documentElement: element(), querySelectorAll: () => [], querySelector: selector => selector === ".live-indicator" ? liveIndicator : element(),
  createElement: element, createTextNode: text => ({textContent: text})
};
const source = fs.readFileSync("web/app.js", "utf8").replace(
  /  poll\(\);\s+setInterval\(poll, 1300\);\s+setInterval\(renderElapsed, 1000\);/,
  "globalThis.ui = {interfaceSettings, applyInterfaceSettings, previewSettingsFile, restoreSettings, exportSettings, clearSnapshotPreview, renderArtifacts, SessionViewCache, sessionCache, prefetchRecentSessions, renderSessions, renderStartStop, switchSession, cacheCompletedSession, poll, renderDependencies, fillConfig, configPayload, renderVpnProfile, renderSelections, renderSummary, renderElapsed, appendEvents, renderVerbose, renderReplay, seekReplay, tickReplay, post, setStartPending(value) { startPending = value; }, setSessions(value) { sessions = value; }, setReplay(value) { replay = value; }, setSelected(value) { selected = value; }};"
);
assert(source.includes("globalThis.ui"), "Could not isolate UI rendering from network startup");
const saved = new Map();
const writes = [];
const storage = {getItem: key => saved.get(key) ?? null, setItem(key, value) { writes.push(key); saved.set(key, value); }};
const context = {document, localStorage: storage, sessionStorage: storage,
  Option: function(text, value) { return {...element(), textContent: text, value}; },
  URL,
  setInterval() {}, requestAnimationFrame: () => 1, cancelAnimationFrame() {},
  performance: {now: () => 1000}, location: {hash: ""}, URLSearchParams,
  matchMedia: () => ({matches: false, addEventListener() {}})};
vm.createContext(context);
vm.runInContext(source, context);
assert.equal(document.documentElement.dataset.theme, "dark");
nodes.get("appearance-amoled").handlers.click();
nodes.get("tint-335").handlers.click();
writes.length = 0;
nodes.get("glassOpacity").handlers.input({target: {value: "37"}});
assert.equal(document.documentElement.style["--tint-hue"], 335);
assert.equal(document.documentElement.style["--glass-opacity"], .37);
assert.equal(nodes.get("tint-335").attributes["aria-pressed"], "true");
assert.equal(nodes.get("glassOpacityValue").textContent, "37%");
assert.equal(writes.length, 0);
nodes.get("glassOpacity").handlers.change();
assert.equal(JSON.parse(saved.get("harpUiSettings")).glass_opacity, 37);
writes.length = 0;
for (let hue = 80; hue <= 179; hue++) nodes.get("glassHue").handlers.input({target: {value: String(hue)}});
assert.equal(nodes.get("tint-335").attributes["aria-pressed"], "false");
assert.equal(nodes.get("glassHueValue").textContent, "179\u00b0");
assert.equal(writes.length, 0, "Slider previews do not write to storage");
nodes.get("glassHue").handlers.change();
assert.deepEqual(writes, ["harpUiSettings"], "One write per drag and no redundant legacy theme write");
assert.equal(JSON.parse(saved.get("harpUiSettings")).glass_hue, 179);
context.ui.applyInterfaceSettings(JSON.parse(saved.get("harpUiSettings")));
assert.equal(writes.length, 1, "Restoring identical preferences does not rewrite them");
nodes.get("resetGlass").handlers.click();
assert.equal(document.documentElement.dataset.theme, "amoled");
assert.equal(document.documentElement.style["--tint-hue"], 215);
assert.equal(document.documentElement.style["--glass-opacity"], .62);
saved.clear();
nodes.get("artifactFilter").value = "all";
const state = {
  id: "test", summary: {status: "active", success: "unknown", mode: "hybrid"},
  started_epoch: Date.now() / 1000 - 120, duration_seconds: 75,
  activity: {}, flags: {}, artifacts: [], recon: []
};
context.ui.setSelected(state);
context.ui.renderSummary();
assert.equal(nodes.get("successDialog").opens, 0);
state.summary.mode = "oracle-only";
state.summary.oracle_model_calls = 3;
state.summary.oracle_input_tokens = 100;
state.summary.oracle_output_tokens = 25;
context.ui.renderSummary();
assert.equal(nodes.get("metricModel").textContent, 3);
assert.equal(nodes.get("metricModelCaption").textContent, "Oracle model");
assert.equal(nodes.get("metricTokens").textContent, "125");
assert(!html.includes('id="delegateButton"'), "Manual delegation control should be removed");
assert(!html.includes('id="stopLocal"'), "The session stop button replaces the local stop control");
assert(html.indexOf('id="startSession"') < html.indexOf('id="resumeOracle"'));
assert(html.indexOf('id="resumeOracle"') < html.indexOf('id="freshRecon"'));
state.summary.mode = "local-only";
state.proxy_only_auto = true;
context.ui.renderSummary();
assert.equal(nodes.get("oracleIdentity").textContent, "Oracle disabled in Proxy-only mode");
state.oracle_provider = "zai";
state.activity.oracle_stopped = "model_stop";
state.summary.mode = "hybrid";
context.ui.renderSummary();
assert.equal(nodes.get("resumeOracle").disabled, false);
state.pending_approval = {source: "local", command: "id", id: "local"};
context.ui.renderSummary();
assert.equal(nodes.get("resumeOracle").disabled, true);
state.pending_approval = null;
delete state.activity.oracle_stopped;
state.proxy_only_auto = false;
state.summary.mode = "hybrid";
state.activity.local_model_progress = {phase: "reasoning", seconds: 12, idle_seconds: 1,
  reasoning_chars: 250, content_chars: 0};
state.activity.local_action = {thought: "Reviewing the submitted results"};
context.ui.renderSummary();
assert.equal(nodes.get("localAction").textContent, "Reviewing the submitted results");
state.activity.local_model_progress = {phase: "waiting", seconds: 15, idle_seconds: 15,
  reasoning_chars: 0, content_chars: 0};
context.ui.renderSummary();
assert.equal(nodes.get("localAction").textContent, "Reviewing the submitted results");
const activitySizeBeforeStream = nodes.get("activityFeed").children.length;
const streamEvents = ["waiting", "reasoning", "responding", "completed", "timed_out", "failed", "cancelled"]
  .map(phase => ({type: "local_model_progress", phase, seconds: 15, idle_seconds: 1,
    reasoning_chars: 250, content_chars: 10}));
context.ui.appendEvents(streamEvents);
assert.equal(nodes.get("activityFeed").children.length, activitySizeBeforeStream,
  "Stream events must stay out of the main activity feed");
nodes.get("verboseFilter").value = "all";
context.ui.renderVerbose();
assert.equal(nodes.get("verboseFeed").children.length, streamEvents.length);
assert.equal(nodes.get("verboseFeed").children[0].children[0].children[1].textContent, "Proxy model stream");
const collapsed = nodes.get("verboseFeed").children[0];
assert.equal(collapsed.children.length, 1, "Collapsed event only renders its summary");
collapsed.open = true; collapsed.handlers.toggle();
const rawFields = collapsed.children.at(-1);
assert.equal(rawFields.children.length, 1, "Event fields are still collapsed");
rawFields.open = true; rawFields.handlers.toggle();
assert.deepEqual(JSON.parse(rawFields.children[1].textContent), streamEvents[0]);
assert.equal(collapsed.handlers.toggle, undefined, "Reopening cannot duplicate event details");
assert.equal(rawFields.handlers.toggle, undefined);
delete state.activity.local_model_progress;
delete state.activity.local_action;
context.ui.renderSummary();
assert.equal(nodes.get("localAction").textContent, "Awaiting a delegated objective.");
state.artifacts.push({id: "user", kind: "flag", title: "user.txt", value: "a".repeat(32)});
state.flags["user.txt"] = {found: true, artifact_id: "user"};
context.ui.renderSummary();
assert.equal(nodes.get("userFlagValue").textContent, "a".repeat(32));
assert.equal(nodes.get("artifactGrid").children.length, 1, "Artifacts must render without a new cycle");
state.artifacts.push({id: "root", kind: "flag", title: "root.txt", value: "b".repeat(32)});
state.flags["root.txt"] = {found: true, artifact_id: "root"};
state.summary.status = "finished";
state.summary.success = "yes";
context.ui.renderSummary();
assert.equal(nodes.get("sessionState").textContent, "FINISHED");
assert.equal(nodes.get("metricElapsed").textContent, "00:01:15");
assert.equal(nodes.get("successDialog").opens, 1);
assert.equal(nodes.get("artifactGrid").children.length, 2);
context.ui.renderElapsed();
context.ui.renderSummary();
assert.equal(nodes.get("metricElapsed").textContent, "00:01:15", "Completed timer must remain frozen");
assert.equal(nodes.get("successDialog").opens, 1, "Polling must not reopen the celebration");
nodes.get("closeSuccess").handlers.click();
assert.equal(nodes.get("successDialog").open, false);
assert.match(html, /rel="icon"[^>]+href="\/favicon.svg"/);
console.log("UI checks passed: live artifacts, flags, frozen timer, celebration, favicon link.");
nodes.get("runtimeSelect").value = "native";
nodes.get("runtimeSelect").handlers.change();
const runtimeMenu = html.match(/<select id="runtimeSelect">([\s\S]*?)<\/select>/)[1];
const selectable = [...runtimeMenu.matchAll(/<option value="([^"]+)"([^>]*)>/g)]
  .filter(([, , attrs]) => !/\b(hidden|disabled)\b/.test(attrs)).map(([, runtime]) => runtime);
assert.deepEqual(selectable, ["wsl", "native"]);
assert.match(html, /option value="native">Native Kali Linux/);
assert.match(html, /id="htbVpnIp"/);
assert.match(html, /id="ovpnFile"/);
assert.match(html, /class="vpn-file-card"/);
assert.match(html, /id="vpnRootDialog"/);
nodes.get("runtimeSelect").value = "wsl";
nodes.get("runtimeSelect").handlers.change();
nodes.get("htbVpnLocation").value = "wsl";
nodes.get("htbVpnLocation").handlers.change();
nodes.get("ovpnPath").value = "/home/kali/.local/share/harp/vpn/htb-0123456789abcdef01234567.ovpn";
nodes.get("ovpnFile").files = [{name: "htb-profile.ovpn"}];
context.ui.renderVpnProfile();
assert.equal(nodes.get("ovpnFileName").textContent, "htb-profile.ovpn");
assert.equal(nodes.get("ovpnStoredName").textContent, "Ready in Kali WSL");
assert.equal(context.ui.configPayload().htb_vpn_location, "wsl");
assert.equal(context.ui.configPayload().htb_ovpn_path, nodes.get("ovpnPath").value);
nodes.get("ovpnPath").value = "";
console.log("Runtime UI checks passed: WSL and native choices.");

(async () => {
  const imageNodes = new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(x => [x[1], element()]));
  imageNodes.get("artifactFilter").value = "image";
  const revoked = [], fetched = [];
  let resolveFetch;
  const imageContext = {...context, document: {...document, documentElement: element(), getElementById: id => imageNodes.get(id)},
    localStorage: {getItem: () => "image-session", setItem() {}},
    sessionStorage: {getItem: () => "test-token", setItem() {}},
    URL: {createObjectURL: () => "blob:image-clue", revokeObjectURL: url => revoked.push(url)},
    fetch: (url, options) => { fetched.push({url, options}); return new Promise(resolve => { resolveFetch = resolve; }); }};
  delete imageContext.ui;
  vm.createContext(imageContext); vm.runInContext(source, imageContext);
  const imageState = {id: "image-session", artifacts: [{id: "a".repeat(32), kind: "image", title: "Lab clue",
    value: "SHA-256: test", source: "/workspace/clue.png", evidence_backed: true,
    attachment: {filename: "clue.png", media_type: "image/png"}}]};
  imageContext.ui.setSelected(imageState);
  imageContext.ui.renderArtifacts(true);
  assert.equal(fetched[0].options.headers["X-HARP-Token"], "test-token");
  assert(fetched[0].url.endsWith("?preview=1"));
  const card = imageNodes.get("artifactGrid").children[0];
  const preview = card.children.find(child => child.className === "artifact-image-wrap");
  resolveFetch({ok: true, blob: async () => ({type: "image/png"})});
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(preview.children[0].src, "blob:image-clue");
  assert.equal(preview.children[0].alt, "Lab clue");
  assert.equal(preview.children[1].target, "_blank");
  assert.equal(preview.children[1].rel, "noopener noreferrer");
  preview.children[0].handlers.error();
  assert.match(preview.children[0].textContent, /could not be rendered/);
  assert.deepEqual(revoked, ["blob:image-clue"]);
  imageContext.ui.renderArtifacts(true);
  const stale = resolveFetch;
  imageContext.ui.setSelected({id: "other", artifacts: []});
  imageContext.ui.renderArtifacts(true);
  stale({ok: true, blob: async () => ({type: "image/png"})});
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(imageNodes.get("artifactGrid").children[0].children[1].textContent, "No artifacts yet");
  imageContext.ui.setSelected(imageState);
  imageContext.ui.renderArtifacts(true);
  resolveFetch({ok: false});
  await new Promise(resolve => setImmediate(resolve));
  const failure = imageNodes.get("artifactGrid").children[0].children.find(child => child.className === "artifact-image-wrap");
  assert.match(failure.children[0].textContent, /preview unavailable/);
  assert.match(html, /option value="image">Images/);
  console.log("Image UI checks passed: authenticated preview, full-size link, filter, stale response, rendering fallback, URL cleanup.");
})().catch(error => { console.error(error); process.exitCode = 1; });

// A rewind must clear future flags/artifacts, and replay must never send a POST.
const initial = {seconds: 0, event: null, summary: {status: "recon", success: "unknown"}, activity: {}, flags: {}, artifacts: [], recon: []};
const final = {seconds: 75, event: null,
  summary: {...state.summary, capability_evidence: {facts: [{host: "lab", principal: "anonymous",
    resource: "QUEUE", operation: "printer.submit", status: "confirmed", observation: 2}], prerequisites: []}},
  activity: {}, flags: {...state.flags}, artifacts: [...state.artifacts],
  recon: [{port: 445, protocol: "tcp", service: "microsoft-ds"}]};
const playback = {id: "test", loading: false, playing: false, seconds: 0, index: -1, duration_seconds: 75,
  session: {id: "test", started_epoch: state.started_epoch}, frames: [initial, final], lastTick: 1000};
context.ui.setReplay(playback);
context.ui.seekReplay(75);
assert.equal(nodes.get("metricFlags").textContent, "2 / 2");
assert.equal(nodes.get("sessionState").textContent, "RECORDED REPLAY");
assert.equal(nodes.get("attackTechnologies").children.length, 1);
assert.equal(nodes.get("attackCapabilities").children[0].children[0].children[0].children[0].textContent, "Print job accepted");
assert(!nodes.has("manualCommand") && !nodes.has("runManual"));
assert.equal(nodes.get("markSuccess").disabled, true);
assert.equal(nodes.get("finishSession").disabled, true);
assert.equal(nodes.get("startSession").disabled, true);
assert.throws(() => context.ui.post("/api/sessions/test/success", {}), /Exit recorded replay/);
context.ui.seekReplay(0);
assert.equal(nodes.get("metricFlags").textContent, "0 / 2");
assert.equal(nodes.get("metricElapsed").textContent, "00:00:00");
assert.equal(nodes.get("userFlagValue").textContent, "Awaiting capture");
assert.equal(nodes.get("attackTechnologies").children[0].textContent, "No open services recorded yet.");
assert.equal(nodes.get("attackCapabilities").children[0].textContent, "No scoped capability observations yet.");
assert.equal(nodes.get("successDialog").open, false);
playback.playing = true;
playback.lastTick = 0;
nodes.get("replaySpeed").value = "4";
context.ui.tickReplay();
assert.equal(playback.seconds, 4);
playback.playing = false;
context.ui.tickReplay();
assert.equal(playback.seconds, 4, "Paused replay must not advance");
playback.frames = [initial, ...[1, 2, 2, 4].map((seconds, index) =>
  ({...initial, seconds, event: {type: "example_" + index}}))];
playback.index = -1;
context.ui.seekReplay(1);
const recordedFeed = nodes.get("activityFeed");
const firstRow = recordedFeed.children[0];
context.ui.seekReplay(2);
assert.equal(recordedFeed.children.length, 3, "Include all events at a shared timestamp");
assert.equal(recordedFeed.children[0], firstRow, "Forward playback preserves existing DOM rows");
context.ui.seekReplay(2);
assert.equal(recordedFeed.children.length, 3, "Repeated seeks do not duplicate events");
context.ui.seekReplay(1);
context.ui.renderVerbose();
assert.equal(recordedFeed.children.length, 1, "Rewind removes later events");
assert.equal(nodes.get("verboseFeed").children.length, 1, "Rewind also clears future verbose rows");
context.ui.seekReplay(4);
assert.equal(recordedFeed.children.length, 4);
console.log("Replay UI checks passed: seek, rewind, speed, pause, and blocked writes.");

context.ui.setReplay(null);
state.summary.local_model_calls = 1;
state.summary.local_estimated_usd = .045148;
state.summary.local_cost_basis = "current_configured_prices";
context.ui.setSelected(state);
context.ui.renderSummary();
assert.match(nodes.get("proxyApiCost").textContent, /\$0\.045148 estimated at current configured prices/);
console.log("Cost UI check passed: current-price estimate and source label.");

Object.assign(state.summary, {total_estimated_usd: .00228, oracle_only_estimated_usd: .0076,
  hybrid_savings_usd: .00532, hybrid_savings_percent: 70, cost_comparison_status: "same_workload_estimate"});
context.ui.renderSummary();
assert.equal(nodes.get("totalApiCost").textContent, "$0.002280");
assert.equal(nodes.get("oracleOnlyCost").textContent, "$0.007600");
assert.equal(nodes.get("hybridSavingsPercent").textContent, "70.0% estimated savings");
state.summary.hybrid_savings_usd = -.001;
state.summary.hybrid_savings_percent = -12.5;
context.ui.renderSummary();
assert.match(nodes.get("hybridSavings").textContent, /extra cost/);
assert.equal(nodes.get("hybridSavingsPercent").textContent, "12.5% higher cost");
console.log("Comparison UI checks passed: total, oracle-only estimate, dollar and percent savings.");

// Repeated polling must retain the same indicator dot and avoid DOM replacement.
const replacements = liveIndicator.replacements || 0;
context.ui.setReplay(null);
context.ui.setSelected(state);
context.ui.renderSummary();
context.ui.renderSummary();
assert.equal(nodes.get("activityStatusText").textContent, "SAVED SESSION");
assert.equal(liveIndicator.replacements || 0, replacements);
state.summary.status = "active";
context.ui.renderSummary();
assert.equal(nodes.get("activityStatusText").textContent, "LIVE");
state.summary.status = "finished";
state.summary.success = "unknown";
state.summary.termination_reason = "host_interrupted";
context.ui.renderSummary();
assert.equal(nodes.get("sessionState").textContent, "INTERRUPTED");
assert.equal(nodes.get("metricOutcome").textContent, "Interrupted");
state.summary.termination_reason = null;
state.summary.success = "yes";
assert.equal(liveIndicator.replacements || 0, replacements);
assert.match(fs.readFileSync("web/app.css", "utf8"), /\.live-indicator i\{animation:none/);
console.log("Status indicator checks passed: stable dot and static styling across refreshes.");

// Adaptive reasoning is opt-in and provider-scoped when saved.
for (const id of ["oracleProvider", "proxyProvider"]) {
  const select = html.match(new RegExp('<select id="' + id + '">([\\s\\S]*?)</select>'));
  assert.deepEqual([...select[1].matchAll(/<option value="([^"]*)"/g)].map(option => option[1]),
    ["", "nvidia_nim", "openai", "zai"]);
}
assert(!("studio" in context.ui.configPayload()));
nodes.get("oracleProvider").value = "zai";
nodes.get("oracleAdaptive").checked = true;
context.ui.renderSelections();
assert.equal(nodes.get("oracleReasoning").disabled, true);
assert.equal(context.ui.configPayload().oracle.adaptive_reasoning, true);
nodes.get("oracleAdaptive").checked = false;
context.ui.renderSelections();
assert.equal(nodes.get("oracleReasoning").disabled, false);
assert.equal(context.ui.configPayload().oracle.adaptive_reasoning, false);
nodes.get("oracleProvider").value = "nvidia_nim";
nodes.get("oracleAdaptive").checked = true;
assert.equal(context.ui.configPayload().oracle.adaptive_reasoning, false);
console.log("Adaptive effort UI checks passed: toggle, fixed controls, and provider-scoped persistence.");
assert(html.indexOf('id="oracleSearch"') > html.indexOf('id="oracleAdaptive"'));
assert(html.indexOf('id="oracleSearch"') < html.indexOf('id="oracleReasoning"'));
assert(!/id="oracleSearch"[^>]*\bchecked/.test(html), "Search defaults off");
nodes.get("oracleSearch").checked = true;
for (const provider of ["zai", "openai", "nvidia_nim"]) {
  nodes.get("oracleProvider").value = provider;
  assert.equal(context.ui.configPayload().oracle.web_search_enabled, true);
}
nodes.get("oracleSearch").checked = false;
assert.equal(context.ui.configPayload().oracle.web_search_enabled, false);
console.log("Research UI checks passed: toggle beneath adaptive reasoning, defaults off, provider-independent persistence.");
context.ui.setSelected(state);
for (const [status, label] of [["disabled", "Disabled"], ["enabled_unused", "no requests yet"],
  ["requested", "in progress"], ["completed", "completed"], ["failed", "failed"], ["interrupted", "interrupted"]]) {
  state.summary.research_status = status;
  context.ui.renderSummary();
  assert(nodes.get("researchStatus").textContent.includes(label), `Research status missing: ${status}`);
}
state.summary.research_usage = {search_requests: 1, source_requests: 2, failed_requests: 0};
context.ui.renderSummary();
assert(nodes.get("researchStatus").textContent.includes("1 searches · 2 source reads · 0 failures"));
state.summary.research_usage = {search_requests: 1, source_requests: 0, source_reads: 2, failed_requests: 0};
context.ui.renderSummary();
assert(nodes.get("researchStatus").textContent.includes("2 source reads"), "Cached CVE reads must count without a source fetch");
delete state.summary.research_usage;
console.log("Research activity checks passed: unused, active, completed, failed and interrupted sessions.");
assert(/data-page="artifacts"[\s\S]*?data-page="attack-surface"[\s\S]*?data-page="oracle"/.test(html),
  "Attack Surface must be directly below Artifacts in the sidebar");
assert(!html.includes('id="capabilityFacts"'), "Capability evidence must leave the Overview page");
state.recon = [{port: 445, protocol: "tcp", service: "microsoft-ds", product: "Sample Server", version: "2.1"},
  {port: 80, protocol: "tcp", service: "http", product: "", version: ""}];
state.summary.capability_evidence = {revision: 2, facts: [{host: "lab", principal: "anonymous", resource: "QUEUE",
  operation: "printer.submit", status: "confirmed", source: "terminal", observation: 3, quote: "putting file sample.txt"},
  {host: "lab", principal: "unknown", resource: "tcp:445", operation: "server.product", status: "confirmed", source: "recon", recon: 1}],
  prerequisites: [{fact: "server.version", resource: "service", state: "not_observable"}], omitted: 2};
context.ui.renderSummary();
assert.equal(nodes.get("attackTechnologies").children.length, 2);
assert.equal(nodes.get("attackTechnologies").children[0].children[0].children[0].textContent, "80/tcp");
assert.equal(nodes.get("attackTechnologies").children[1].children[1].textContent, "Sample Server");
assert.equal(nodes.get("attackCapabilities").children.length, 1, "Service fingerprints belong in the inventory");
assert.equal(nodes.get("attackCapabilities").children[0].children[0].children[0].children[0].textContent, "Print job accepted");
assert.equal(nodes.get("attackCapabilities").children[0].children[0].children[1].textContent, "confirmed");
assert.equal(nodes.get("attackPrerequisites").children[0].children[0].children[1].textContent, "not observable");
assert(nodes.get("attackOmitted").textContent.includes("2 older observations"));
state.recon = [];
delete state.summary.capability_evidence;
context.ui.renderSummary();
assert.equal(nodes.get("attackCapabilities").children[0].textContent, "No scoped capability observations yet.");
console.log("Attack Surface UI checks passed: navigation, inventory, scoped outcomes, prerequisites, and empty state.");

const whippetConfig = JSON.parse(fs.readFileSync("harp.example.json", "utf8"));
assert(/id="whippetEnabled"[^>]*\bchecked/.test(html), "Whippet should appear enabled before configuration loads");
delete whippetConfig.whippet_enabled;
context.ui.fillConfig(whippetConfig);
assert.equal(nodes.get("whippetEnabled").checked, true, "Older configurations must keep Whippet enabled");
nodes.get("whippetEnabled").checked = false;
assert.equal(context.ui.configPayload().whippet_enabled, false);
nodes.get("whippetEnabled").checked = true;
assert.equal(context.ui.configPayload().whippet_enabled, true);
console.log("Whippet UI checks passed: legacy default and saved toggle values.");

(async () => {
  const backupNodes = new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(x => [x[1], element()]));
  const values = new Map(), calls = [], downloaded = [], revoked = [];
  const cfg = JSON.parse(fs.readFileSync("harp.example.json", "utf8"));
  const preferences = {theme: "amoled", mode: "frontier-only", replay_speed: "8", replay_skip_idle: false, fresh_recon: true, api_key_provider: "zai"};
  const snapshot = {format: "harp-settings", version: 1, created_at: "2026-11-08T12:00:00+00:00", config: cfg, ui: preferences};
  class BackupURL extends URL {}
  BackupURL.createObjectURL = () => "blob:settings-backup";
  BackupURL.revokeObjectURL = url => revoked.push(url);
  const backupContext = {...context, URL: BackupURL, Blob, setTimeout: fn => { fn(); }, clearTimeout() {},
    Option: function(text, value) { return {...element(), textContent: text, value}; },
    localStorage: {getItem: key => values.get(key) || null, setItem: (key, value) => values.set(key, value), removeItem: key => values.delete(key)},
    sessionStorage: {getItem: () => "test-control-token", setItem() {}},
    document: {...document, documentElement: element(), getElementById: id => backupNodes.get(id),
      createElement: tag => ({...element(), click() { if (tag === "a") downloaded.push(this.download); }})},
    fetch: async (url, options = {}) => {
      calls.push({url, body: options.body && JSON.parse(options.body)});
      assert.equal(options.headers["X-HARP-Token"], "test-control-token");
      const result = url === "/api/settings/export" ? {snapshot} : url === "/api/settings/preview" ? {preview: {
        created_at: snapshot.created_at, target: "target", runtime: "wsl", oracle: cfg.oracle, proxy: cfg.local, ui: preferences, included_key_providers: []}} :
        url === "/api/settings/apply" ? {config: {...cfg, ui: preferences}, ui: preferences, recovery_id: "a".repeat(32)} :
        url === "/api/settings/recovery" ? {snapshot} :
        {config: cfg, sessions: [], selected: null, keys: {}, model: {logs: []}, dependencies: {status: "ready", issues: []}};
      return {ok: true, json: async () => result};
    }};
  delete backupContext.ui;
  vm.createContext(backupContext); vm.runInContext(source, backupContext);
  await backupContext.ui.exportSettings();
  assert.equal(calls[0].body.include_keys, false);
  assert(downloaded[0].startsWith("harp-settings-"));
  assert.deepEqual(revoked, ["blob:settings-backup"]);
  const beforeInvalid = calls.length;
  await backupContext.ui.previewSettingsFile({size: 3, text: async () => "bad"});
  assert.equal(calls.length, beforeInvalid, "Invalid JSON must not be posted");
  await backupContext.ui.previewSettingsFile({size: 50000, text: async () => "{}"});
  assert.equal(calls.length, beforeInvalid, "Oversized files must not be posted");
  await backupContext.ui.previewSettingsFile({size: 2000, text: async () => JSON.stringify(snapshot)});
  assert.equal(calls[calls.length - 1].url, "/api/settings/preview");
  assert(!calls.some(call => call.url === "/api/settings/apply"), "Choosing a backup must not apply it");
  assert.match(backupNodes.get("snapshotPreview").textContent, /Theme: amoled/);
  await backupContext.ui.restoreSettings();
  assert.equal(calls.find(call => call.url === "/api/settings/apply").body.restore_keys, false);
  assert.equal(backupNodes.get("modeSelect").value, "oracle-only");
  assert.equal(backupNodes.get("replaySpeed").value, "8");
  assert.equal(backupContext.document.documentElement.dataset.theme, "amoled");
  assert.equal(JSON.parse(values.get("harpUiSettings")).api_key_provider, "zai");
  assert(!calls.some(call => /sessions\/start|model\/start/.test(call.url)), "Restoring cannot start work");
  const afterApply = calls.length;
  await backupContext.ui.restoreSettings();
  assert.equal(calls.length, afterApply, "Applied snapshot must be released from memory");
  await backupNodes.get("snapshotRecovery").handlers.click();
  assert(downloaded[1].startsWith("harp-settings-before-restore-"));
  console.log("Snapshot UI checks passed: export, preview before apply, invalid files, preference restoration, recovery download, no automatic execution.");
})().catch(error => { console.error(error); process.exitCode = 1; });

context.ui.setReplay(null);
context.ui.renderDependencies({status: "warning", key: "wsl-kali", target: "WSL lab / peter", issues: ["Missing tools: whippet"], command: "python scripts/install_dependencies.py --runtime wsl --distro lab --user peter", tools: {bloodhound_collector: "bloodhound-python", certipy: "certipy-ad"}});
assert.match(nodes.get("dependencyDetected").textContent, /bloodhound-python \(legacy collector\)/);
assert.match(nodes.get("dependencyDetected").textContent, /certipy-ad/);
assert.match(nodes.get("dependencyResult").textContent, /Missing tools: whippet/);
context.ui.renderDependencies({status: "warning", runtime: "native", key: "native", target: "Native Kali / current user", issues: ["Missing tools: whippet"], command: "sudo -v && python3 scripts/install_dependencies.py --runtime native"});
assert.match(nodes.get("dependencyAuth").textContent, /system authentication dialog/);
assert.match(nodes.get("dependencyCommand").textContent, /sudo -v/);
context.ui.renderDependencies({status: "warning", key: "wsl-kali", target: "WSL lab / peter", issues: ["Missing tools: whippet"], command: "python scripts/install_dependencies.py --runtime wsl --distro lab --user peter", tools: {bloodhound_collector: "bloodhound-python", certipy: "certipy-ad"}});
nodes.get("dependencyWarning").handlers.click();
assert.equal(nodes.get("dependencyDialog").open, true);
assert.match(nodes.get("dependencyTarget").textContent, /WSL lab \/ peter/);
context.ui.renderDependencies({status: "installing", key: "wsl-kali", target: "WSL lab / peter", installation: {logs: ["Installing Whippet"]}});
assert.equal(nodes.get("dependencyDone").disabled, true);
assert.equal(nodes.get("dependencyInstall").disabled, true);
assert.equal(nodes.get("dependencyLog").textContent, "Installing Whippet");
context.ui.renderDependencies({status: "ready", key: "wsl-kali", target: "WSL lab / peter"});
assert.match(nodes.get("dependencyResult").textContent, /installed and verified/);
assert.equal(nodes.get("dependencyDone").disabled, false);
nodes.get("dependencyDone").handlers.click();
assert.equal(nodes.get("dependencyDialog").open, false);
context.ui.renderDependencies({status: "ready", key: "wsl-kali", target: "WSL lab / peter"});
assert.equal(nodes.get("dependencyDialog").open, false, "Polling must not reopen dependency setup after Done");
context.ui.renderDependencies({status: "warning", key: "wsl-kali", target: "WSL lab / peter", blocked: true});
assert.equal(nodes.get("dependencyInstall").disabled, true);
assert.match(fs.readFileSync("web/app.css", "utf8"), /dependency-result\.ready\{[^}]*#22c55e/);
console.log("Dependency UI checks passed: warning, focused dialog, progress, green success, Done dismissal, active-session guard.");

// A fresh browser/app instance must respect the persisted session acknowledgment.
const freshNodes = new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(x => [x[1], element()]));
const freshDocument = {...document, documentElement: element(), getElementById: id => {
  assert(freshNodes.has(id)); return freshNodes.get(id);
}};
const freshContext = {...context, document: freshDocument};
delete freshContext.ui;
vm.createContext(freshContext);
vm.runInContext(source, freshContext);
const viewedSession = {...state, id: "previously-viewed", summary: {...state.summary, status: "finished", success: "yes"},
  success_viewed: true, flags: {"user.txt": {found: true}, "root.txt": {found: true}}};
freshContext.ui.setSelected(viewedSession);
freshContext.ui.renderSummary();
freshContext.ui.setSelected({...viewedSession, id: "another-viewed"});
freshContext.ui.renderSummary();
assert.equal(freshNodes.get("successDialog").opens, 0, "Previously viewed successes stay silent across instances and session switches");
freshContext.ui.setSelected({...viewedSession, id: "unseen-success", success_viewed: false});
freshContext.ui.renderSummary();
assert.equal(freshNodes.get("successDialog").opens, 1, "A newly seen success still celebrates");
freshContext.ui.renderSummary();
assert.equal(freshNodes.get("successDialog").opens, 1);
console.log("Persistent success UI checks passed: new instance, session switching, and unseen success.");

(async () => {
  const requests = [];
  const cacheContext = {...context, document: freshDocument, AbortController,
    sessionStorage: {getItem: key => key === "harpControlToken" ? "test-token" : null, setItem() {}},
    fetch: (url, options) => new Promise(resolve => requests.push({url, options, resolve}))};
  delete cacheContext.ui;
  vm.createContext(cacheContext);
  vm.runInContext(source, cacheContext);
  cacheContext.ui.setSelected(viewedSession);
  let encodes = 0;
  cacheContext.JSON = {stringify(value) { encodes++; return JSON.stringify(value); }, parse: JSON.parse};
  cacheContext.ui.cacheCompletedSession();
  assert.equal(encodes, 1, "Measure a normal completed session only once");
  cacheContext.ui.appendEvents([{type: "terminal_output", text: "x".repeat(1_000_100)}]);
  cacheContext.ui.cacheCompletedSession();
  assert.equal(encodes, 3, "An oversized snapshot is remeasured only after removing events");
  assert.equal(cacheContext.ui.sessionCache.get(viewedSession.id).events.length, 0);
  cacheContext.ui.switchSession("uncached-session");
  assert.equal(requests.length, 1);
  cacheContext.ui.switchSession(viewedSession.id);
  assert.equal(requests.length, 2, "Click starts a request immediately instead of waiting for the polling timer");
  assert.equal(requests[0].options.signal.aborted, true);
  assert.equal(freshNodes.get("metricFlags").textContent, "2 / 2", "Cached completed-session metrics render before the request returns");
  requests[0].resolve({ok: true, json: async () => ({selected: {id: "stale"}})});
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(freshNodes.get("metricFlags").textContent, "2 / 2", "Late responses cannot overwrite the selected session");
  await cacheContext.ui.poll();
  assert.equal(requests.length, 2, "An older request's cleanup cannot release a newer request's busy guard");
  cacheContext.ui.switchSession("third-session");
  assert.equal(requests.length, 3);
  assert.equal(requests[1].options.signal.aborted, true);
  console.log("Session switching checks passed: instant cached view, immediate fetch, abort, stale-response protection.");
})().catch(error => { console.error(error); process.exitCode = 1; });

// The toolbar opens the dialog that owns the list.
assert.match(html, /<div class="top-actions">\s*<button id="openSessionNavigator"[^>]*>Recorded Sessions Picker<\/button>\s*<button id="saveSession"/);
assert.doesNotMatch(html.match(/<aside class="sidebar">[\s\S]*?<\/aside>/)[0], /id="(?:openSessionNavigator|sessionList)"/);
assert.match(html, /<dialog id="sessionNavigator"[^>]*>[\s\S]*?id="sessionList"[\s\S]*?<\/dialog>/);

// Stable keyed rows must retain hover/focus across polling, including large lists.
const manySessions = Array.from({length: 150}, (_, index) => ({id: `session-${index}`, status: "finished", mode: "hybrid", target: `lab-${index}`}));
context.ui.setSessions(manySessions);
context.ui.renderSessions();
const sessionList = nodes.get("sessionList");
assert.equal(sessionList.children.length, 150);
sessionList.scrollTop = 90;
let scrolledToCurrent = false;
sessionList.querySelector = selector => {
  assert.equal(selector, ".selected");
  return {scrollIntoView() { scrolledToCurrent = true; }};
};
const navigator = nodes.get("sessionNavigator");
nodes.get("openSessionNavigator").handlers.click();
assert.equal(navigator.open, true);
assert.equal(sessionList.scrollTop, 0);
assert.equal(scrolledToCurrent, true);
nodes.get("closeSessionNavigator").handlers.click();
assert.equal(navigator.open, false);
const originalRows = sessionList.children.slice();
const listReplacements = sessionList.replacements;
context.ui.setSessions(manySessions.map(item => ({...item})));
context.ui.renderSessions();
assert.equal(sessionList.replacements, listReplacements);
assert(originalRows.every((row, index) => row === sessionList.children[index]), "Polling must preserve hovered row elements");
context.ui.setSessions(manySessions.map((item, index) => ({
  ...item, flags_found: index === 4 ? 1 : index === 5 ? 2 : 0, unseen_flags: index === 4 ? 1 : 0
})));
context.ui.renderSessions();
assert.equal(sessionList.children[4], originalRows[4]);
const indicators = index => sessionList.children[index].children[0].children[0].children[1].children;
assert.equal(indicators(4)[0].textContent, "!");
assert.equal(indicators(4)[0].hidden, false);
assert.equal(indicators(4)[1].textContent, "✓");
assert.equal(indicators(4)[1].dataset.flags, "1");
assert.equal(indicators(5)[1].dataset.flags, "2");
assert.equal(indicators(5)[1].hidden, false);
assert.equal(indicators(6)[1].hidden, true);
context.ui.setSessions(manySessions.map((item, index) => ({...item, imported: index === 4})));
context.ui.renderSessions();
assert.equal(sessionList.children[4].children[0].children[0].children[0].textContent, "lab-4 (upload)");
context.ui.setSessions(manySessions.slice(1));
context.ui.renderSessions();
assert.equal(sessionList.children[0], originalRows[1]);

const lru = new context.ui.SessionViewCache(3, 10000);
lru.set("a", {id: "a"}, true); lru.set("b", {id: "b"}, true); lru.set("c", {id: "c"}, true);
lru.get("a");
lru.set("d", {id: "d"}, true);
assert(!lru.has("b") && lru.has("a") && lru.has("c") && lru.has("d"), "Evict least recently viewed, not oldest-created");
lru.set("prefetch", {id: "prefetch"});
assert(!lru.has("prefetch"), "An unviewed background result must not displace viewed sessions");
lru.set("e", {id: "e"}, true, "c");
assert(lru.has("c"), "Selected session remains pinned");
const bounded = new context.ui.SessionViewCache(20, 150);
for (let index = 0; index < 50; index++) bounded.set(String(index), {value: "x".repeat(15)}, true);
assert(bounded.bytes <= 150 && bounded.entries.size <= 20, "Cache obeys its count and size budgets");
console.log("Session navigator/LRU checks passed: toolbar trigger, stable rows, 150 sessions, viewed recency, pinned session, memory budget.");

// Confetti runs only on explicit dismissal and removes every particle afterward.
const confettiLayer = nodes.get("successConfetti");
const originalCreate = document.createElement;
const finishedAnimations = [];
document.createElement = () => {
  const piece = element();
  piece.remove = () => confettiLayer.removeChild(piece);
  piece.animate = (frames, options) => {
    assert(options.duration >= 1800 && options.duration <= 3000);
    assert.equal(frames[frames.length - 1].opacity, 0);
    return {finished: {then: finish => finishedAnimations.push(finish)}};
  };
  return piece;
};
nodes.get("successDialog").showModal();
nodes.get("closeSuccess").handlers.click();
assert.equal(nodes.get("successDialog").open, false);
assert.equal(confettiLayer.children.length, 90);
nodes.get("closeSuccess").handlers.click();
assert.equal(finishedAnimations.length, 90, "Repeated clicks on a closed dialog must not start another burst");
finishedAnimations.forEach(finish => finish());
assert.equal(confettiLayer.children.length, 0);
const originalMedia = context.matchMedia;
context.matchMedia = query => ({matches: query === "(prefers-reduced-motion: reduce)"});
context.ui.applyInterfaceSettings({animation_mode: "off"});
nodes.get("successDialog").showModal();
nodes.get("closeSuccess").handlers.click();
assert.equal(confettiLayer.children.length, 0, "Off must disable confetti");
context.ui.applyInterfaceSettings({animation_mode: "on"});
context.matchMedia = originalMedia;
document.createElement = originalCreate;
console.log("Confetti checks passed: explicit dismissal, single burst, particle cleanup, animation preference.");

// Exercise actual animation frames, including Windows' reduced-motion setting.
{
  const motionNodes = new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(x => [x[1], element()]));
  const rings = Array.from({length: 3}, () => ({style: {}}));
  const nav = ["overview", "settings"].map(page => ({...element(), dataset: {page}}));
  const visibilityHandlers = [];
  const compact = {matches: false, addEventListener(name, fn) { this.change = fn; }};
  const frames = new Map(), mediaHandlers = {}, stored = new Map();
  let clock = 1000, nextFrame = 0;
  const systemMotion = {matches: true, addEventListener(name, handler) { mediaHandlers[name] = handler; }};
  const motionContext = {...context,
    document: {...document, documentElement: element(), getElementById: id => motionNodes.get(id),
      addEventListener(name, fn) { if (name === "visibilitychange") visibilityHandlers.push(fn); },
      querySelectorAll: selector => selector === ".hero-graphic .orbit" ? rings : selector === ".nav-item" ? nav : [],
      createElement: () => {
        const piece = element();
        piece.remove = () => motionNodes.get("successConfetti").removeChild(piece);
        piece.animate = () => ({finished: new Promise(() => {})});
        return piece;
      }},
    localStorage: {getItem: key => stored.get(key) || null, setItem: (key, value) => stored.set(key, value)},
    performance: {now: () => clock},
    requestAnimationFrame: callback => { frames.set(++nextFrame, callback); return nextFrame; },
    cancelAnimationFrame: id => frames.delete(id),
    matchMedia: query => query === "(prefers-reduced-motion: reduce)" ? systemMotion : compact};
  delete motionContext.ui;
  vm.createContext(motionContext); vm.runInContext(source, motionContext);
  const tick = () => { clock += 100; const pending = [...frames.values()]; frames.clear(); pending.forEach(fn => fn(clock)); };
  motionContext.ui.setStartPending(true);
  motionContext.ui.renderStartStop();
  assert.equal(frames.size, 1, "Live startup schedules animation even when OS animations are off");
  tick();
  const initial = rings.map(ring => ring.style.transform);
  tick();
  assert(rings.every((ring, i) => ring.style.transform !== initial[i]), "Every live orbit moves");
  const [overview, settings] = nav;
  settings.handlers.click();
  motionContext.ui.renderStartStop();
  assert.equal(frames.size, 0, "A hidden overview stays idle across renders");
  compact.matches = true; compact.change();
  overview.handlers.click();
  assert.equal(frames.size, 0, "Small screens hide the graphic even on Overview");
  compact.matches = false; compact.change();
  assert.equal(frames.size, 1, "Returning to desktop resumes one loop");
  motionNodes.get("glassHue").handlers.input({target: {value: "55"}});
  motionContext.document.hidden = true; visibilityHandlers.forEach(fn => fn());
  assert.equal(frames.size, 0, "Background tabs pause animation");
  assert.equal(JSON.parse(stored.get("harpUiSettings")).glass_hue, 55, "Hiding the page saves a pending preview");
  motionContext.document.hidden = false; visibilityHandlers.forEach(fn => fn());
  assert.equal(frames.size, 1);
  motionContext.ui.setStartPending(false);
  for (const status of ["recon", "active"]) {
    motionContext.ui.setSessions([{id: "live", status}]);
    motionContext.ui.renderStartStop();
    assert.equal(frames.size, 1, "Polling retains one animation loop during " + status);
    tick();
  }
  motionNodes.get("successDialog").showModal();
  motionNodes.get("closeSuccess").handlers.click();
  assert.equal(motionNodes.get("successConfetti").children.length, 90, "Default On restores confetti with OS reduced motion");
  motionContext.ui.applyInterfaceSettings({animation_mode: "system"});
  assert.equal(frames.size, 0, "Follow system stops live motion when reduced motion is requested");
  assert.equal(motionNodes.get("successConfetti").children.length, 0);
  motionNodes.get("successDialog").showModal(); motionNodes.get("closeSuccess").handlers.click();
  assert.equal(motionNodes.get("successConfetti").children.length, 0, "Follow system also disables confetti");
  systemMotion.matches = false; mediaHandlers.change();
  assert.equal(frames.size, 1, "Follow system responds to preference changes");
  motionContext.ui.setSessions([{id: "live", status: "finished"}]); motionContext.ui.renderStartStop();
  assert.equal(frames.size, 0, "Completion stops live orbits");
  const playback = {loading: false, playing: true, seconds: 5, lastTick: clock, duration_seconds: 100};
  motionContext.ui.setReplay(playback);
  motionContext.ui.applyInterfaceSettings({animation_mode: "on"});
  assert.equal(frames.size, 1, "Replay schedules only its own animation loop");
  tick();
  const playing = rings[0].style.transform;
  playback.seconds += 2; tick();
  assert.notEqual(rings[0].style.transform, playing, "Replay orbits move");
  settings.handlers.click();
  const hiddenAngle = rings[0].style.transform;
  playback.seconds += 5;
  motionContext.ui.applyInterfaceSettings({animation_mode: "on"});
  assert.equal(frames.size, 0, "Hidden replay does not animate");
  assert.equal(rings[0].style.transform, hiddenAngle);
  overview.handlers.click();
  assert.notEqual(rings[0].style.transform, hiddenAngle, "Replay catches up immediately on return");
  assert.equal(frames.size, 1);
  playback.playing = false; motionContext.ui.applyInterfaceSettings({animation_mode: "on"});
  assert.equal(frames.size, 0, "Paused replay has no animation loop");
  playback.playing = true; motionContext.ui.applyInterfaceSettings({animation_mode: "off"});
  assert.equal(frames.size, 0, "Off disables replay as well as live motion");
  assert.equal(JSON.parse(stored.get("harpUiSettings")).animation_mode, "off", "Preference persists");
  assert.equal(motionContext.ui.interfaceSettings().animation_mode, "off", "Snapshots include animation preference");
  assert(!fs.readFileSync("web/app.css", "utf8").includes(".confetti-layer{display:none}"), "CSS must not silently override explicit On");
  console.log("Animation checks passed: live startup/recon/active frames, OS override, confetti, replay, pause, system preference, persistence.");
}

(async () => {
  let inFlight = 0, maximum = 0;
  const urls = [];
  const preloadNodes = new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(x => [x[1], element()]));
  const preloadContext = {...context, document: {...document, documentElement: element(), getElementById: id => preloadNodes.get(id)},
    sessionStorage: {getItem: key => key === "harpControlToken" ? "test-token" : null, setItem() {}},
    fetch: async url => {
      urls.push(url); maximum = Math.max(maximum, ++inFlight);
      await new Promise(resolve => setImmediate(resolve));
      inFlight--;
      return {ok: true, json: async () => ({id: url.split("/")[3], summary: {status: "finished"}, events: [], success_viewed: false})};
    }};
  delete preloadContext.ui;
  vm.createContext(preloadContext); vm.runInContext(source, preloadContext);
  preloadContext.ui.setSessions(manySessions);
  await preloadContext.ui.prefetchRecentSessions();
  assert.equal(urls.length, 10);
  assert.equal(maximum, 2, "Startup prefetch uses only two concurrent requests");
  assert(urls.every(url => url.endsWith("/view")));
  assert.equal(preloadContext.ui.sessionCache.entries.size, 10);
  assert([...preloadContext.ui.sessionCache.entries.values()].every(entry => entry.viewed === 0));
  assert.equal(preloadNodes.get("successDialog").opens, 0, "Prefetch is not a view and must not acknowledge or celebrate success");
  await preloadContext.ui.prefetchRecentSessions();
  assert.equal(urls.length, 10, "Do not repeat startup prefetch every poll");
  console.log("Startup prefetch checks passed: ten sessions, bounded concurrency, no viewed acknowledgments.");
})().catch(error => { console.error(error); process.exitCode = 1; });
