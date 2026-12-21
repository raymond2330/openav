// OpenAV desktop frontend. Talks to the Rust backend through Tauri commands
// (src-tauri/src/commands.rs) and events.
//
// Security: file names and paths come from potentially malicious files, so all
// dynamic text is inserted with textContent / createElement — never innerHTML.

"use strict";

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const dialog = window.__TAURI__.dialog;

// ---------------------------------------------------------------------------
// Small DOM helpers
// ---------------------------------------------------------------------------

const $ = (id) => document.getElementById(id);

/** Creates an element with optional class and text content. */
function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
}

function button(label, className, onClick) {
    const node = el("button", `btn btn-small ${className}`, label);
    node.type = "button";
    node.addEventListener("click", onClick);
    return node;
}

function badge(text) {
    return el("span", `badge badge-${String(text).toLowerCase()}`, text);
}

/** A list row: title, subtitle lines and action buttons. */
function listItem(titleNodes, subLines, actions) {
    const li = el("li", "item");
    const main = el("div", "item-main");
    const title = el("div", "item-title");
    for (const node of titleNodes) {
        title.append(typeof node === "string" ? document.createTextNode(node) : node);
    }
    main.append(title);
    for (const line of subLines) {
        if (line) main.append(el("div", "item-sub", line));
    }
    li.append(main);
    if (actions && actions.length) {
        const box = el("div", "item-actions");
        box.append(...actions);
        li.append(box);
    }
    return li;
}

function fillList(listId, items, emptyText, render) {
    const list = $(listId);
    list.replaceChildren();
    if (!items.length) {
        list.append(el("li", "empty", emptyText));
        return;
    }
    for (const item of items) list.append(render(item));
}

function formatDate(value) {
    if (!value) return "";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function formatSize(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

let toastTimer = null;
function toast(message, isError = false) {
    const node = $("toast");
    node.textContent = message;
    node.classList.toggle("error", isError);
    node.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => node.classList.add("hidden"), isError ? 8000 : 4000);
}

/** Runs a backend command, showing errors as a toast. Returns undefined on failure. */
async function call(command, args) {
    try {
        return await invoke(command, args);
    } catch (error) {
        toast(String(error), true);
        return undefined;
    }
}

/** Disables a button while an async action runs. */
async function withBusy(btn, action) {
    btn.disabled = true;
    try {
        await action();
    } finally {
        btn.disabled = false;
    }
}

// ---------------------------------------------------------------------------
// Navigation
// ---------------------------------------------------------------------------

const viewLoaders = {
    dashboard: loadDashboard,
    scan: loadBoostToggle,
    quarantine: loadQuarantine,
    protection: loadProtection,
    history: loadHistory,
    settings: loadSettings,
};

function showView(name) {
    for (const item of document.querySelectorAll(".nav-menu li")) {
        item.classList.toggle("active", item.dataset.view === name);
    }
    for (const view of document.querySelectorAll(".view")) {
        view.classList.toggle("active", view.id === `${name}-view`);
    }
    const loader = viewLoaders[name];
    if (loader) loader();
}

for (const item of document.querySelectorAll(".nav-menu li")) {
    item.addEventListener("click", () => showView(item.dataset.view));
}

// ---------------------------------------------------------------------------
// Dashboard
// ---------------------------------------------------------------------------

let protectionEnabled = false;

function renderProtection(status, engineLoaded) {
    protectionEnabled = status.enabled;
    const dot = $("status-dot");
    dot.classList.toggle("on", status.enabled);
    dot.classList.toggle("off", engineLoaded && !status.enabled);
    if (!engineLoaded) {
        $("status-title").textContent = "Loading signatures…";
        $("status-text").textContent = "This takes a few seconds on first start.";
    } else if (status.enabled) {
        const parts = [];
        const folderCount = status.watched_paths.length;
        if (status.realtime) parts.push(`watching ${folderCount} ${folderCount === 1 ? "folder" : "folders"}`);
        if (status.behavior) parts.push("behavior monitoring");
        if (status.ransomware_guard) parts.push("ransomware guard");
        if (status.usb) parts.push("USB drive scanning");
        $("status-title").textContent = "You are protected";
        $("status-text").textContent = `Active: ${parts.join(", ")}.`;
    } else {
        $("status-title").textContent = "Real-time protection is off";
        $("status-text").textContent = "Files are only checked when you scan them.";
    }
    const toggle = $("toggle-protection-btn");
    toggle.textContent = status.enabled ? "Turn off protection" : "Turn on protection";
    toggle.className = status.enabled ? "btn btn-secondary" : "btn btn-primary";
    toggle.disabled = !engineLoaded;
}

function renderEngine(engine) {
    if (!engine) return;
    $("stat-signatures").textContent = (engine.hash_signatures + engine.yara_rules).toLocaleString();
    $("stat-signatures-sub").textContent =
        `${engine.yara_rules} YARA rules, ${engine.hash_signatures} hashes · version ${engine.signature_version} (${engine.signature_origin})`;
    $("stat-ml").textContent = engine.ml_status;
    if (engine.rejected_rule_files.length) {
        toast(`Some rule files were rejected: ${engine.rejected_rule_files.join("; ")}`, true);
    }
}

async function loadDashboard() {
    const data = await call("get_dashboard");
    if (!data) return;
    $("version-label").textContent = `OpenAV ${data.version}`;
    renderProtection(data.protection, Boolean(data.engine));
    renderEngine(data.engine);

    if (data.last_scan) {
        $("stat-last-scan").textContent = `${data.last_scan.threats_found} threats`;
        $("stat-last-scan-sub").textContent =
            `${data.last_scan.scan_type} scan · ${formatDate(data.last_scan.started_at)} · ${data.last_scan.files_scanned} files`;
    } else {
        $("stat-last-scan").textContent = "Never";
        $("stat-last-scan-sub").textContent = "Run a quick scan to check your computer.";
    }
    $("stat-detections").textContent = data.detections_total;
    $("stat-quarantine").textContent = `${data.quarantine_count} files in quarantine`;
    $("data-dir-label").textContent = `Data folder: ${data.data_dir}`;
    setScanning(data.scanning);
}

$("toggle-protection-btn").addEventListener("click", (event) =>
    withBusy(event.currentTarget, async () => {
        const status = await call("set_protection", { enabled: !protectionEnabled });
        if (status) renderProtection(status, true);
    })
);

$("update-signatures-btn").addEventListener("click", (event) =>
    withBusy(event.currentTarget, async () => {
        toast("Checking GitHub for new signatures…");
        const outcome = await call("update_signatures");
        if (outcome) {
            toast(outcome.message);
            loadDashboard();
        }
    })
);

$("dash-quick-scan-btn").addEventListener("click", () => {
    showView("scan");
    startScan("quick");
});

// ---------------------------------------------------------------------------
// Scanning
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Boost mode toggle
// ---------------------------------------------------------------------------

const boostToggle = $("boost-toggle");

async function loadBoostToggle() {
    const settings = await call("get_settings");
    if (settings) boostToggle.checked = settings.boost_mode;
}

boostToggle.addEventListener("change", async () => {
    const wanted = boostToggle.checked;
    boostToggle.disabled = true;
    const saved = await call("set_boost_mode", { enabled: wanted });
    boostToggle.disabled = false;
    if (saved === undefined) {
        boostToggle.checked = !wanted; // saving failed: show the real state
        return;
    }
    // Keep the Settings form's copy current so saving it does not undo this change.
    if (loadedSettings) loadedSettings.boost_mode = saved;
    toast(saved ? "Boost mode on: next scans use every core and skip unchanged files." : "Boost mode off: next scans check every file.");
});

function setScanning(active) {
    for (const btn of document.querySelectorAll("[data-scan]")) btn.disabled = active;
    boostToggle.disabled = active;
    $("dash-quick-scan-btn").disabled = active;
    $("scan-progress").classList.toggle("hidden", !active && !$("scan-progress").dataset.finished);
}

function threatItem(threat) {
    const actions = [];
    if (threat.detection_id !== null && threat.detection_id !== undefined) {
        actions.push(
            button("Report", "btn-secondary", () =>
                call("report_detection", { detectionId: threat.detection_id, falsePositive: false })
            ),
            button("Not a virus", "btn-secondary", () =>
                call("report_detection", { detectionId: threat.detection_id, falsePositive: true })
            )
        );
    }
    return listItem(
        [badge(threat.verdict), threat.detection_name],
        [threat.path, `Action: ${threat.action}`],
        actions
    );
}

async function startScan(kind) {
    let paths = null;
    if (kind === "custom") {
        const selected = await dialog.open({ directory: true, multiple: false, title: "Choose a folder to scan" });
        if (!selected) return;
        paths = [selected];
    }

    $("threat-list").replaceChildren();
    $("scan-results").classList.add("hidden");
    $("progress-fill").style.width = "0%";
    $("progress-fill").parentElement.classList.add("indeterminate");
    $("scan-status").textContent = "Finding files…";
    $("scan-current").textContent = "";
    $("scan-details").textContent = "";
    delete $("scan-progress").dataset.finished;
    $("scan-progress").classList.remove("hidden");
    $("cancel-scan-btn").disabled = false;
    setScanning(true);

    const summary = await call("start_scan", { kind, paths });
    $("scan-progress").dataset.finished = "true";
    setScanning(false);
    $("cancel-scan-btn").disabled = true;
    if (!summary) {
        $("progress-fill").parentElement.classList.remove("indeterminate");
        $("scan-status").textContent = "Scan failed.";
        return;
    }
    $("progress-fill").parentElement.classList.remove("indeterminate");
    const finishedShare = summary.cancelled && summary.files_total ? summary.files_scanned / summary.files_total : 1;
    $("progress-fill").style.width = `${(finishedShare * 100).toFixed(1)}%`;
    $("scan-current").textContent = "";
    $("scan-details").textContent = scanDetails(summary);
    const unchangedNote = summary.boost ? ` (${summary.files_unchanged.toLocaleString()} unchanged, skipped)` : "";
    $("scan-status").textContent =
        `${summary.cancelled ? "Scan cancelled" : "Scan complete"}${summary.boost ? " with Boost" : ""}: ` +
        `${summary.files_scanned.toLocaleString()} files checked${unchangedNote}, ${summary.threats.length} threats found.`;
    $("scan-results").classList.remove("hidden");
    fillList("threat-list", summary.threats, "No threats found.", threatItem);
}

for (const btn of document.querySelectorAll("[data-scan]")) {
    btn.addEventListener("click", () => startScan(btn.dataset.scan));
}

$("cancel-scan-btn").addEventListener("click", () => {
    invoke("cancel_scan");
    $("scan-status").textContent = "Cancelling…";
});

const DRIVE_KINDS = {
    local: "local disk",
    removable: "removable drive",
    network: "network drive",
    optical: "CD/DVD drive",
    unknown: "unknown drive type",
};

/** Drives covered and left out, and files that could not be fully checked. */
function scanDetails(summary) {
    const parts = [];
    const drive = (entry) => `${entry.path} (${DRIVE_KINDS[entry.kind] || entry.kind})`;
    if (summary.drives.length) parts.push(`Scanned: ${summary.drives.map(drive).join(", ")}.`);
    if (summary.skipped_drives.length) {
        const skipped = summary.skipped_drives.map((entry) => `${drive(entry)}: ${entry.reason}`);
        parts.push(`Not scanned: ${skipped.join("; ")}.`);
    }
    if (summary.files_skipped) parts.push(`${summary.files_skipped.toLocaleString()} files over the size limit were skipped.`);
    if (summary.errors) parts.push(`${summary.errors.toLocaleString()} files or folders could not be read (in use or access denied).`);
    return parts.join(" ");
}

listen("scan-progress", (event) => {
    // Ignore updates that arrive after the scan result has been shown.
    if ($("scan-progress").dataset.finished) return;
    const progress = event.payload;
    const bar = $("progress-fill").parentElement;
    const unchangedNote = progress.files_unchanged ? ` (${progress.files_unchanged.toLocaleString()} unchanged)` : "";
    if (progress.discovery_complete) {
        bar.classList.remove("indeterminate");
        const percent = progress.files_total ? (progress.files_scanned / progress.files_total) * 100 : 100;
        $("progress-fill").style.width = `${percent.toFixed(1)}%`;
        $("scan-status").textContent =
            `Checked ${progress.files_scanned.toLocaleString()} of ${progress.files_total.toLocaleString()} files${unchangedNote} · ${progress.threats_found} threats`;
    } else {
        // Files are scanned while folders are still being walked; the total is not known yet.
        bar.classList.add("indeterminate");
        $("scan-status").textContent =
            `Checked ${progress.files_scanned.toLocaleString()} files${unchangedNote}, still finding files · ${progress.threats_found} threats`;
    }
    if (progress.current_path) $("scan-current").textContent = progress.current_path;
});

// Threats from scans and from real-time protection.
listen("threat-detected", (event) => {
    const threat = event.payload;
    if (threat.source === "usb") {
        toast(`USB drive: ${threat.detection_name} in ${threat.path} (${threat.action})`, true);
    } else if (threat.source === "scan") {
        $("scan-results").classList.remove("hidden");
        const list = $("threat-list");
        list.querySelector(".empty")?.remove();
        list.append(threatItem(threat));
    } else {
        toast(`Real-time protection: ${threat.detection_name} in ${threat.path} (${threat.action})`, true);
    }
});

listen("behavior-alert", (event) => {
    const alert = event.payload;
    toast(`Behavior alert: ${alert.process_name} — ${alert.description} (${alert.action})`, true);
});

// USB protection: one line per drive, updated as its scan progresses.
const usbLines = new Map();
listen("usb-event", (event) => {
    const usb = event.payload;
    const describe = {
        connected: "connected, scan starting…",
        scanning: `scanning… ${usb.files_scanned.toLocaleString()} files checked, ${usb.threats_found} threats`,
        finished: usb.threats_found
            ? `${usb.threats_found} threat(s) found in ${usb.files_scanned.toLocaleString()} files`
            : `clean (${usb.files_scanned.toLocaleString()} files checked)`,
        cancelled: "scan stopped",
        failed: `scan failed: ${usb.error}`,
        removed: "removed",
    }[usb.stage];
    let line = usbLines.get(usb.drive);
    if (!line) {
        line = el("li", "", "");
        usbLines.set(usb.drive, line);
        $("usb-events").prepend(line);
    }
    if (usb.stage === "removed" && line.firstChild) {
        // Keep the drive's last result (and warnings) visible after it is unplugged.
        line.firstChild.textContent += " (drive removed)";
        return;
    }
    line.replaceChildren(document.createTextNode(`${usb.drive} ${describe}`));
    for (const warning of usb.warnings) line.append(el("div", "item-sub", `Warning: ${warning}`));
    if (usb.stage === "connected") toast(`USB drive ${usb.drive} connected — scanning it now.`);
    if (usb.stage === "finished" && (usb.threats_found || usb.warnings.length)) {
        toast(`USB drive ${usb.drive}: ${usb.threats_found} threat(s), ${usb.warnings.length} warning(s). See Protection & Repair.`, true);
    }
});

async function loadUsbBlock() {
    const status = await call("get_usb_block");
    if (!status) return;
    $("usb-block-row").classList.toggle("hidden", !status.supported);
    $("usb-block-toggle").checked = status.enabled;
}

$("usb-block-toggle").addEventListener("change", async (event) => {
    const toggle = event.currentTarget;
    const wanted = toggle.checked;
    toggle.disabled = true;
    toast("Windows will ask for administrator approval…");
    const status = await call("set_usb_block", { enabled: wanted });
    toggle.disabled = false;
    if (status) {
        toggle.checked = status.enabled;
        toast(status.enabled
            ? "Programs on USB drives are now blocked by Windows (reconnect drives that are already plugged in)."
            : "Programs on USB drives are allowed again.");
    } else {
        toggle.checked = !wanted;
    }
});

listen("engine-ready", () => loadDashboard());
listen("engine-error", (event) => toast(`Could not load signatures: ${event.payload}`, true));
listen("protection-changed", (event) => renderProtection(event.payload, true));

// ---------------------------------------------------------------------------
// Quarantine
// ---------------------------------------------------------------------------

async function loadQuarantine() {
    const items = await call("list_quarantine");
    if (!items) return;
    fillList("quarantine-list", items, "The quarantine is empty.", (item) =>
        listItem(
            [item.detection],
            [item.original_path, `${formatDate(item.quarantined_at)} · ${formatSize(item.size)} · SHA-256 ${item.sha256}`],
            [
                button("Restore", "btn-secondary", () => restoreItem(item, false)),
                button("Restore & allow", "btn-secondary", () => restoreItem(item, true)),
                button("Delete", "btn-danger", async () => {
                    if (await call("delete_quarantine", { id: item.id }) !== undefined) {
                        toast("Deleted permanently.");
                        loadQuarantine();
                    }
                }),
            ]
        )
    );
}

async function restoreItem(item, allow) {
    const path = await call("restore_quarantine", { id: item.id, allow });
    if (path) {
        toast(allow ? `Restored and allowlisted: ${path}` : `Restored: ${path}`);
        loadQuarantine();
    }
}

// ---------------------------------------------------------------------------
// Protection & repair
// ---------------------------------------------------------------------------

async function loadProtection() {
    loadUsbBlock();
    const [dashboard, alerts] = await Promise.all([call("get_dashboard"), call("get_alerts", { limit: 50 })]);
    if (dashboard) {
        const status = dashboard.protection;
        const details = $("protection-details");
        details.replaceChildren(
            el("li", "", `Real-time file scanning: ${status.realtime ? "on" : "off"}`),
            el("li", "", `Process behavior monitoring: ${status.behavior ? "on" : "off"}`),
            el("li", "", `Ransomware guard: ${status.ransomware_guard ? "on" : "off"}`),
            el("li", "", `USB drive scanning: ${status.usb ? "on" : "off"}`)
        );
        $("usb-status").textContent = status.usb
            ? "USB drives are scanned as soon as they are connected."
            : "USB drives are not scanned automatically (turn on real-time protection, or the setting in Settings).";
        for (const path of status.watched_paths) details.append(el("li", "item-sub", `Watching ${path}`));
    }
    if (alerts) {
        fillList("alert-list", alerts, "No behavior alerts.", (alert) =>
            listItem(
                [badge(alert.severity), `${alert.process_name}: ${alert.description}`],
                [alert.command_line, `${formatDate(alert.detected_at)} · rule ${alert.rule} · ${alert.action}`],
                []
            )
        );
    }
}

$("scan-persistence-btn").addEventListener("click", (event) =>
    withBusy(event.currentTarget, async () => {
        const findings = await call("scan_persistence");
        if (!findings) return;
        // Problems first.
        const order = { malicious: 0, suspicious: 1, orphaned: 2, clean: 3 };
        findings.sort((a, b) => order[a.status] - order[b.status]);
        fillList("repair-list", findings, "No autostart entries found.", (finding) => {
            const actions = [];
            if (finding.status !== "clean") {
                actions.push(
                    button("Remove", "btn-danger", async () => {
                        const backup = await call("remove_persistence", { id: finding.entry.id });
                        if (backup) toast(`Removed. Undo from the command line: openav repair undo ${backup.id}`);
                        $("scan-persistence-btn").click(); // refresh the list
                    })
                );
            }
            return listItem(
                [badge(finding.status === "clean" ? "ok" : finding.status), finding.entry.name],
                [finding.entry.command, `in ${finding.entry.source}`, ...finding.reasons],
                actions
            );
        });
    })
);

$("check-hosts-btn").addEventListener("click", (event) =>
    withBusy(event.currentTarget, async () => {
        const findings = await call("check_hosts");
        if (!findings) return;
        const list = $("repair-list");
        list.replaceChildren();
        if (!findings.length) {
            list.append(el("li", "empty", "The hosts file looks fine."));
            return;
        }
        for (const finding of findings) {
            list.append(listItem([badge("suspicious"), `${finding.domain} → ${finding.address}`], [`line ${finding.line_number}: ${finding.line}`], []));
        }
        list.append(
            listItem(["Fix the hosts file"], ["Comments out these lines (a backup is kept). Requires running OpenAV as administrator."], [
                button("Fix", "btn-danger", async () => {
                    const fixed = await call("repair_hosts");
                    if (fixed !== undefined) toast(`Disabled ${fixed} lines in the hosts file.`);
                }),
            ])
        );
    })
);

// ---------------------------------------------------------------------------
// History
// ---------------------------------------------------------------------------

async function loadHistory() {
    const [detections, scans] = await Promise.all([
        call("get_detections", { limit: 100 }),
        call("get_history", { limit: 50 }),
    ]);
    if (detections) {
        fillList("detection-list", detections, "No detections yet.", (d) =>
            listItem(
                [badge(d.verdict), d.detection_name],
                [d.file_path, `${formatDate(d.detected_at)} · ${d.engine} · ${d.action}`],
                [
                    button("Report", "btn-secondary", () => call("report_detection", { detectionId: d.id, falsePositive: false })),
                    button("Not a virus", "btn-secondary", () => call("report_detection", { detectionId: d.id, falsePositive: true })),
                ]
            )
        );
    }
    if (scans) {
        const body = $("scan-history-body");
        body.replaceChildren();
        for (const scan of scans) {
            const row = el("tr");
            for (const value of [formatDate(scan.started_at), scan.scan_type, scan.files_scanned, scan.threats_found, scan.status]) {
                row.append(el("td", "", value));
            }
            body.append(row);
        }
    }
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

const form = $("settings-form");
const listSettings = ["exclusions", "realtime_paths"];
let loadedSettings = null;

async function loadSettings() {
    const settings = await call("get_settings");
    if (!settings) return;
    loadedSettings = settings;
    for (const input of form.elements) {
        if (!input.name || !(input.name in settings)) continue;
        const value = settings[input.name];
        if (input.type === "checkbox") input.checked = Boolean(value);
        else if (listSettings.includes(input.name)) input.value = value.join("\n");
        else input.value = value;
    }
}

form.addEventListener("submit", async (event) => {
    event.preventDefault();
    // Start from the loaded settings so fields without a form control are preserved.
    const settings = { ...loadedSettings };
    for (const input of form.elements) {
        if (!input.name) continue;
        if (input.type === "checkbox") settings[input.name] = input.checked;
        else if (input.type === "number") settings[input.name] = Number(input.value);
        else if (listSettings.includes(input.name)) {
            settings[input.name] = input.value.split("\n").map((line) => line.trim()).filter(Boolean);
        } else settings[input.name] = input.value.trim();
    }
    const status = await call("save_settings", { settings });
    if (status) {
        loadedSettings = settings;
        boostToggle.checked = settings.boost_mode;
        toast("Settings saved.");
    }
});

$("self-test-btn").addEventListener("click", (event) =>
    withBusy(event.currentTarget, async () => {
        const results = await call("run_self_test");
        if (!results) return;
        const output = $("maintenance-output");
        output.replaceChildren();
        for (const result of results) {
            const line = el("li");
            line.append(badge(result.passed ? "ok" : "high"), document.createTextNode(`${result.name}: ${result.detail}`));
            output.append(line);
        }
    })
);

$("check-app-update-btn").addEventListener("click", (event) =>
    withBusy(event.currentTarget, async () => {
        const release = await call("check_app_update");
        if (!release) return;
        const output = $("maintenance-output");
        output.replaceChildren();
        if (release.is_newer) {
            const line = el("li", "", `OpenAV ${release.tag} is available. `);
            line.append(button("Open downloads", "btn-primary", () => call("open_project_page", { page: "releases" })));
            output.append(line);
        } else {
            output.append(el("li", "", "You have the latest version."));
        }
    })
);

for (const btn of document.querySelectorAll("[data-page]")) {
    btn.addEventListener("click", () => call("open_project_page", { page: btn.dataset.page }));
}

// ---------------------------------------------------------------------------
// Start
// ---------------------------------------------------------------------------

loadDashboard();
