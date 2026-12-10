const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => Array.from(document.querySelectorAll(selector));

const state = {
    samples: null,
    lastUrlResult: null,
    lastBatchResult: null,
    history: [],
    stats: null,
};

const VIEW_META = {
    overview: ["SOC Overview & Telemetry", "Multi-engine heuristic threat detection for URLs, messages, and files"],
    url: ["Phishing URL Analyzer", "Lexical, domain-spoofing, punycode, and structural risk scoring"],
    batch: ["Batch URL Scanner", "Bulk URL triage and CSV threat export (up to 100 URLs)"],
    message: ["Message & Email Scanner", "Social-engineering detection chained with live URL inspection"],
    malware: ["Static Malware File Scanner", "Non-executing cryptographic hashing, magic-byte checks, entropy & IOC scan"],
    intel: ["Threat Intelligence & Scoring", "White-box heuristic weights, entropy thresholds, and architecture"],
    history: ["Audit History & Reports", "Persistent SQLite scan telemetry and exportable reports"],
};

// ---------------- UTILITIES ----------------

function showToast(message, isInfo = false) {
    const toast = $("#toast");
    $("#toastMessage").textContent = message || "Something went wrong.";
    toast.classList.toggle("toast-info", Boolean(isInfo));
    toast.classList.remove("hidden");
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => toast.classList.add("hidden"), 5000);
}

function verdictClass(label) {
    const norm = String(label || "").toLowerCase();
    if (norm === "phishing" || norm === "high risk") return "verdict-danger";
    if (norm === "suspicious") return "verdict-warn";
    return "verdict-safe";
}

function gaugeColor(score) {
    if (score >= 60) return "#ef4444";
    if (score >= 30) return "#f59e0b";
    return "#22c55e";
}

function setGauge(ringSelector, score) {
    const ring = $(ringSelector);
    if (!ring) return;
    const clamped = Math.max(0, Math.min(100, Number(score) || 0));
    const circumference = 2 * Math.PI * 50; // r=50 -> ~314.16
    const dash = (clamped / 100) * circumference;
    ring.setAttribute("stroke-dasharray", `${dash.toFixed(1)} ${circumference.toFixed(1)}`);
    ring.setAttribute("stroke", gaugeColor(clamped));
}

function createVerdictBadge(label) {
    const span = document.createElement("span");
    span.className = `verdict-pill ${verdictClass(label)}`;
    span.textContent = label;
    return span;
}

function formatTimestamp(iso) {
    if (!iso) return "—";
    return iso.replace("T", " ").slice(0, 19);
}

async function apiRequest(url, options = {}) {
    const response = await fetch(url, options);
    const data = await response.json().catch(() => ({}));
    if (!response.ok || data.ok === false) {
        throw new Error(data.error || `Request failed (${response.status})`);
    }
    return data;
}

async function postJSON(url, body) {
    return apiRequest(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
    });
}

function downloadFile(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
}

// ---------------- NAVIGATION ----------------

function switchView(viewId) {
    $$(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${viewId}`));
    $$(".nav-item").forEach((n) => n.classList.toggle("active", n.dataset.view === viewId));
    const [title, subtitle] = VIEW_META[viewId] || ["CyberShield AI", ""];
    $("#pageTitle").textContent = title;
    $("#pageSubtitle").textContent = subtitle;
    $("#sidebar").classList.remove("open");

    if (viewId === "overview") refreshDashboard();
    if (viewId === "history") loadHistory();
}

// ---------------- DASHBOARD TELEMETRY ----------------

function renderDonut(verdicts) {
    const safe = verdicts.safe || 0;
    const susp = verdicts.suspicious || 0;
    const mal = verdicts.malicious || 0;
    const total = safe + susp + mal;

    $("#donutTotalNum").textContent = total;
    $("#legendSafe").textContent = safe;
    $("#legendSuspicious").textContent = susp;
    $("#legendMalicious").textContent = mal;

    const circ = 2 * Math.PI * 60; // ~376.99
    if (total === 0) {
        $("#donutSafe").setAttribute("stroke-dasharray", `0 ${circ}`);
        $("#donutSuspicious").setAttribute("stroke-dasharray", `0 ${circ}`);
        $("#donutMalicious").setAttribute("stroke-dasharray", `0 ${circ}`);
        return;
    }

    const safeLen = (safe / total) * circ;
    const suspLen = (susp / total) * circ;
    const malLen = (mal / total) * circ;

    $("#donutSafe").setAttribute("stroke-dasharray", `${safeLen.toFixed(1)} ${circ.toFixed(1)}`);
    $("#donutSafe").setAttribute("stroke-dashoffset", "0");

    $("#donutSuspicious").setAttribute("stroke-dasharray", `${suspLen.toFixed(1)} ${circ.toFixed(1)}`);
    $("#donutSuspicious").setAttribute("stroke-dashoffset", (-safeLen).toFixed(1));

    $("#donutMalicious").setAttribute("stroke-dasharray", `${malLen.toFixed(1)} ${circ.toFixed(1)}`);
    $("#donutMalicious").setAttribute("stroke-dashoffset", (-(safeLen + suspLen)).toFixed(1));
}

function renderTopSignals(topSignals) {
    const container = $("#topSignalsChart");
    container.replaceChildren();

    if (!topSignals || topSignals.length === 0) {
        const p = document.createElement("p");
        p.className = "empty-state";
        p.textContent = "Run scans to populate triggered indicator frequency.";
        container.appendChild(p);
        return;
    }

    const maxCount = Math.max(...topSignals.map((s) => s.count), 1);
    for (const item of topSignals) {
        const row = document.createElement("div");
        const head = document.createElement("div");
        head.className = "bar-item-head";

        const label = document.createElement("span");
        label.textContent = item.signal;
        const count = document.createElement("strong");
        count.className = "mono";
        count.textContent = String(item.count);
        head.append(label, count);

        const track = document.createElement("div");
        track.className = "bar-track";
        const fill = document.createElement("div");
        fill.className = "bar-fill";
        fill.style.width = `${Math.max(6, (item.count / maxCount) * 100)}%`;
        track.appendChild(fill);

        row.append(head, track);
        container.appendChild(row);
    }
}

async function refreshDashboard() {
    try {
        const data = await apiRequest("/api/stats");
        const stats = data.stats;
        state.stats = stats;

        $("#kpiTotalScans").textContent = stats.total_scans;
        $("#kpiTypeBreakdown").textContent =
            `URL: ${stats.by_type.url || 0} • Msg: ${stats.by_type.message || 0} • File: ${stats.by_type.file || 0} • Batch: ${stats.by_type.batch || 0}`;

        const threats = (stats.verdicts.malicious || 0) + (stats.verdicts.suspicious || 0);
        $("#kpiThreats").textContent = threats;
        $("#kpiThreatRate").textContent = `${stats.threat_rate}% flagged as Suspicious or High Risk`;

        $("#kpiAvgScore").textContent = stats.avg_score.toFixed(1);
        $("#kpiAvgBar").style.width = `${Math.min(100, stats.avg_score)}%`;

        renderDonut(stats.verdicts);
        renderTopSignals(stats.top_signals);

        const tbody = $("#recentActivityBody");
        tbody.replaceChildren();
        if (!data.recent || data.recent.length === 0) {
            tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">No scans recorded yet. Launch any analyzer to begin.</td></tr>`;
            return;
        }

        for (const row of data.recent) {
            const tr = document.createElement("tr");
            const tdType = document.createElement("td");
            tdType.className = "mono";
            tdType.textContent = row.scan_type.toUpperCase();

            const tdTarget = document.createElement("td");
            tdTarget.className = "mono";
            tdTarget.textContent = row.target;

            const tdScore = document.createElement("td");
            tdScore.className = "mono";
            tdScore.textContent = `${row.score}/100`;

            const tdVerdict = document.createElement("td");
            tdVerdict.appendChild(createVerdictBadge(row.label));

            const tdTime = document.createElement("td");
            tdTime.className = "mono";
            tdTime.textContent = formatTimestamp(row.created_at);

            tr.append(tdType, tdTarget, tdScore, tdVerdict, tdTime);
            tbody.appendChild(tr);
        }
    } catch (err) {
        showToast(err.message);
    }
}

// ---------------- URL ANALYZER ----------------

async function analyzeURL() {
    const input = $("#urlInput");
    const btn = $("#analyzeBtn");
    const url = input.value.trim();

    if (!url) {
        showToast("Please enter a website URL to analyze.");
        return;
    }

    btn.disabled = true;
    btn.textContent = "Analyzing...";

    try {
        const data = await postJSON("/api/predict", { url });
        state.lastUrlResult = data;

        $("#normUrl").textContent = data.url;
        $("#score").textContent = data.score;
        $("#label").textContent = data.label;

        const badge = $("#scoreBadge");
        badge.className = `verdict-pill ${verdictClass(data.label)}`;
        badge.textContent = data.label;

        setGauge("#urlGaugeRing", data.score);

        // Domain anatomy pills
        const f = data.features || {};
        const anatomy = $("#urlAnatomy");
        anatomy.replaceChildren();
        const anatomyItems = [
            ["Scheme", (f.scheme || "—").toUpperCase()],
            ["Subdomain", f.subdomain || "(none)"],
            ["Registered Domain", f.registered_domain || f.host || "—"],
            ["TLD", f.tld ? `.${f.tld}` : "(none)"],
            ["Host Entropy", f.host_entropy ?? "—"],
        ];
        for (const [k, v] of anatomyItems) {
            const pill = document.createElement("span");
            pill.className = "anatomy-pill";
            pill.innerHTML = `${k}: <strong></strong>`;
            pill.querySelector("strong").textContent = String(v);
            anatomy.appendChild(pill);
        }

        // Signals
        const signalsWrap = $("#signals");
        signalsWrap.replaceChildren();
        if (!data.signals || data.signals.length === 0) {
            signalsWrap.innerHTML = `<p class="empty-state">No risk signals triggered.</p>`;
        } else {
            for (const sig of data.signals) {
                const card = document.createElement("div");
                card.className = "signal-card";

                const top = document.createElement("div");
                top.className = "signal-card-top";
                const title = document.createElement("span");
                title.textContent = `${sig.feature} (val: ${sig.value})`;
                const weight = document.createElement("span");
                const contrib = Number(sig.contribution || 0);
                weight.className = `signal-weight ${contrib < 0 ? "positive" : ""}`;
                weight.textContent = contrib > 0 ? `+${contrib}` : `${contrib}`;
                top.append(title, weight);

                const why = document.createElement("div");
                why.className = "signal-why";
                why.textContent = sig.why || "";

                card.append(top, why);
                signalsWrap.appendChild(card);
            }
        }

        // Features table
        const tbody = $("#featuresBody");
        tbody.replaceChildren();
        for (const [key, val] of Object.entries(f)) {
            const tr = document.createElement("tr");
            const tdKey = document.createElement("td");
            tdKey.className = "mono";
            tdKey.textContent = key;

            const tdVal = document.createElement("td");
            tdVal.className = "mono";
            tdVal.textContent = typeof val === "number" && !Number.isInteger(val) ? val.toFixed(4) : String(val);

            tr.append(tdKey, tdVal);
            tbody.appendChild(tr);
        }

        $("#resultCard").classList.remove("hidden");
        refreshDashboard();
    } catch (err) {
        showToast(err.message);
    } finally {
        btn.disabled = false;
        btn.textContent = "Analyze URL";
    }
}

// ---------------- BATCH URL SCANNER ----------------

function updateBatchCounter() {
    const lines = $("#batchInput").value.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    $("#batchCountNote").textContent = `${lines.length} URL${lines.length === 1 ? "" : "s"} queued`;
}

async function runBatchScan() {
    const urls = $("#batchInput").value.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    if (urls.length === 0) {
        showToast("Enter at least one URL to run a batch scan.");
        return;
    }

    const btn = $("#runBatchBtn");
    btn.disabled = true;
    btn.textContent = "Scanning Batch...";

    try {
        const data = await postJSON("/api/predict-batch", { urls });
        state.lastBatchResult = data;

        const s = data.summary;
        $("#batchTotal").textContent = s.total;
        $("#batchPhishing").textContent = s.counts.Phishing || 0;
        $("#batchSuspicious").textContent = s.counts.Suspicious || 0;
        $("#batchLegit").textContent = s.counts.Legitimate || 0;

        const tbody = $("#batchResultsBody");
        tbody.replaceChildren();
        for (const item of data.results) {
            const tr = document.createElement("tr");

            const tdUrl = document.createElement("td");
            tdUrl.className = "mono";
            tdUrl.textContent = item.url;

            const tdScore = document.createElement("td");
            tdScore.className = "mono";
            tdScore.textContent = `${item.score}/100`;

            const tdVerdict = document.createElement("td");
            tdVerdict.appendChild(createVerdictBadge(item.label));

            const tdSig = document.createElement("td");
            tdSig.textContent = (item.signals || []).slice(0, 3).map((sig) => sig.feature).join(", ") || "None";

            tr.append(tdUrl, tdScore, tdVerdict, tdSig);
            tbody.appendChild(tr);
        }

        $("#batchResultCard").classList.remove("hidden");
        $("#exportBatchCsvBtn").classList.remove("hidden");
        refreshDashboard();
    } catch (err) {
        showToast(err.message);
    } finally {
        btn.disabled = false;
        btn.textContent = "Run Batch Analysis";
    }
}

// ---------------- MESSAGE SCANNER ----------------

async function analyzeMessage() {
    const message = $("#messageInput").value.trim();
    if (!message) {
        showToast("Please paste a message or email to analyze.");
        return;
    }

    const btn = $("#messageAnalyzeBtn");
    btn.disabled = true;
    btn.textContent = "Analyzing...";

    try {
        const data = await postJSON("/api/analyze-message", { message });

        $("#messageScore").textContent = data.score;
        const badge = $("#messageLabel");
        badge.className = `verdict-pill ${verdictClass(data.label)}`;
        badge.textContent = data.label;
        $("#messageRecommendation").textContent = data.recommendation;
        setGauge("#msgGaugeRing", data.score);

        const signalsWrap = $("#messageSignals");
        signalsWrap.replaceChildren();
        if (!data.signals || data.signals.length === 0) {
            signalsWrap.innerHTML = `<p class="empty-state">No major scam or urgency indicators detected.</p>`;
        } else {
            for (const sig of data.signals) {
                const card = document.createElement("div");
                card.className = "signal-card";
                const top = document.createElement("div");
                top.className = "signal-card-top";
                const name = document.createElement("span");
                name.textContent = sig.feature;
                const weight = document.createElement("span");
                weight.className = "signal-weight";
                weight.textContent = `+${sig.weight}`;
                top.append(name, weight);
                card.appendChild(top);
                signalsWrap.appendChild(card);
            }
        }

        const urlsWrap = $("#messageUrlsWrap");
        urlsWrap.replaceChildren();
        if (!data.url_analyses || data.url_analyses.length === 0) {
            urlsWrap.innerHTML = `<p class="empty-state">No embedded URLs detected in this message.</p>`;
        } else {
            const tableWrap = document.createElement("div");
            tableWrap.className = "table-wrap";
            const table = document.createElement("table");
            table.className = "data-table";
            table.innerHTML = `<thead><tr><th>URL</th><th>Score</th><th>Verdict</th></tr></thead>`;
            const tb = document.createElement("tbody");
            for (const u of data.url_analyses) {
                const tr = document.createElement("tr");
                const tdUrl = document.createElement("td");
                tdUrl.className = "mono";
                tdUrl.textContent = u.url;
                const tdSc = document.createElement("td");
                tdSc.className = "mono";
                tdSc.textContent = `${u.score}/100`;
                const tdLb = document.createElement("td");
                tdLb.appendChild(createVerdictBadge(u.label));
                tr.append(tdUrl, tdSc, tdLb);
                tb.appendChild(tr);
            }
            table.appendChild(tb);
            tableWrap.appendChild(table);
            urlsWrap.appendChild(tableWrap);
        }

        $("#messageResult").classList.remove("hidden");
        refreshDashboard();
    } catch (err) {
        showToast(err.message);
    } finally {
        btn.disabled = false;
        btn.textContent = "Analyze Message";
    }
}

// ---------------- MALWARE FILE SCANNER ----------------

async function scanSelectedFile(overrideFile = null) {
    const file = overrideFile || $("#fileInput").files[0];
    if (!file) {
        showToast("Please select or drop a file first.");
        return;
    }

    if (file.size > 10 * 1024 * 1024) {
        showToast("File size must be 10 MB or less.");
        return;
    }

    const btn = $("#scanFileBtn");
    btn.disabled = true;
    btn.textContent = "Scanning File...";

    const formData = new FormData();
    formData.append("file", file);

    try {
        const data = await apiRequest("/api/scan-file", {
            method: "POST",
            body: formData,
        });

        $("#fileName").textContent = data.filename;
        $("#fileExtension").textContent = data.extension;
        $("#fileDetectedType").textContent = data.detected_type || "Unknown";
        $("#fileSize").textContent = `${(data.size_bytes / 1024).toFixed(2)} KB`;
        $("#fileHash").textContent = data.sha256;
        $("#fileSha1").textContent = data.sha1 || "—";
        $("#fileMd5").textContent = data.md5 || "—";
        $("#fileScore").textContent = data.score;

        const badge = $("#fileLabel");
        badge.className = `verdict-pill ${verdictClass(data.label)}`;
        badge.textContent = data.label;

        $("#fileMismatchBadge").classList.toggle("hidden", !data.extension_mismatch);
        $("#fileRecommendation").textContent = data.recommendation;
        $("#scannerNote").textContent = data.scanner_note;

        setGauge("#fileGaugeRing", data.score);

        const entropy = Number(data.entropy || 0);
        $("#fileEntropyVal").textContent = `${entropy.toFixed(3)} / 8.000`;
        $("#fileEntropyFill").style.width = `${Math.min(100, (entropy / 8) * 100)}%`;

        const sigList = $("#fileSignals");
        sigList.replaceChildren();
        if (!data.signals || data.signals.length === 0) {
            const li = document.createElement("li");
            li.textContent = "No static malware warning signs detected.";
            sigList.appendChild(li);
        } else {
            for (const s of data.signals) {
                const li = document.createElement("li");
                li.textContent = s;
                sigList.appendChild(li);
            }
        }

        const urlList = $("#fileEmbeddedUrls");
        urlList.replaceChildren();
        if (!data.embedded_urls || data.embedded_urls.length === 0) {
            const li = document.createElement("li");
            li.textContent = "No embedded URLs extracted.";
            urlList.appendChild(li);
        } else {
            for (const u of data.embedded_urls) {
                const li = document.createElement("li");
                li.className = "mono";
                li.textContent = u;
                urlList.appendChild(li);
            }
        }

        $("#fileResult").classList.remove("hidden");
        refreshDashboard();
    } catch (err) {
        showToast(err.message);
    } finally {
        btn.disabled = false;
        btn.textContent = "Scan File";
    }
}

// ---------------- HISTORY & SAMPLES ----------------

async function loadHistory() {
    try {
        const data = await apiRequest("/api/history?limit=100");
        state.history = data.history || [];
        renderHistoryTable();
    } catch (err) {
        showToast(err.message);
    }
}

function renderHistoryTable() {
    const filter = $("#historyFilter").value;
    const rows = filter === "all"
        ? state.history
        : state.history.filter((item) => item.scan_type === filter);

    const tbody = $("#historyTableBody");
    tbody.replaceChildren();

    if (rows.length === 0) {
        tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No matching scan records found.</td></tr>`;
        return;
    }

    for (const item of rows) {
        const tr = document.createElement("tr");
        const tdId = document.createElement("td");
        tdId.className = "mono";
        tdId.textContent = `#${item.id}`;

        const tdType = document.createElement("td");
        tdType.className = "mono";
        tdType.textContent = item.scan_type.toUpperCase();

        const tdTarget = document.createElement("td");
        tdTarget.className = "mono";
        tdTarget.textContent = item.target;

        const tdScore = document.createElement("td");
        tdScore.className = "mono";
        tdScore.textContent = `${item.score}/100`;

        const tdVerdict = document.createElement("td");
        tdVerdict.appendChild(createVerdictBadge(item.label));

        const tdSigs = document.createElement("td");
        tdSigs.textContent = (item.signals || []).slice(0, 3).join(", ") || "—";

        const tdTime = document.createElement("td");
        tdTime.className = "mono";
        tdTime.textContent = formatTimestamp(item.created_at);

        tr.append(tdId, tdType, tdTarget, tdScore, tdVerdict, tdSigs, tdTime);
        tbody.appendChild(tr);
    }
}

async function initSamplesAndIntel() {
    try {
        const data = await apiRequest("/api/samples");
        state.samples = data;

        const urlPresets = $("#urlPresets");
        urlPresets.replaceChildren();
        for (const item of data.urls || []) {
            const btn = document.createElement("button");
            btn.className = "chip-btn";
            btn.textContent = item.name;
            btn.addEventListener("click", () => {
                $("#urlInput").value = item.url;
                analyzeURL();
            });
            urlPresets.appendChild(btn);
        }

        const msgPresets = $("#messagePresets");
        msgPresets.replaceChildren();
        for (const item of data.messages || []) {
            const btn = document.createElement("button");
            btn.className = "chip-btn";
            btn.textContent = item.name;
            btn.addEventListener("click", () => {
                $("#messageInput").value = item.message;
                analyzeMessage();
            });
            msgPresets.appendChild(btn);
        }

        // Scoring weights table in Threat Intel view
        const weightsBody = $("#scoringWeightsBody");
        weightsBody.replaceChildren();
        const weights = data.scoring_model?.weights || {};
        const explanations = data.scoring_model?.explanations || {};
        for (const [feat, w] of Object.entries(weights)) {
            const tr = document.createElement("tr");
            const tdFeat = document.createElement("td");
            tdFeat.className = "mono";
            tdFeat.textContent = feat;

            const tdW = document.createElement("td");
            tdW.className = "mono";
            tdW.textContent = w > 0 ? `+${w}` : String(w);

            const tdExp = document.createElement("td");
            tdExp.textContent = explanations[feat] || "Heuristic risk indicator.";

            tr.append(tdFeat, tdW, tdExp);
            weightsBody.appendChild(tr);
        }
    } catch (err) {
        showToast(err.message);
    }
}

// ---------------- INIT ----------------

document.addEventListener("DOMContentLoaded", () => {
    $("#toastClose").addEventListener("click", () => $("#toast").classList.add("hidden"));
    $("#menuToggle").addEventListener("click", () => $("#sidebar").classList.toggle("open"));

    $$(".nav-item").forEach((btn) => {
        btn.addEventListener("click", () => switchView(btn.dataset.view));
    });

    $$("[data-jump]").forEach((btn) => {
        btn.addEventListener("click", () => switchView(btn.dataset.jump));
    });

    $("#analyzeBtn").addEventListener("click", analyzeURL);
    $("#urlInput").addEventListener("keydown", (e) => {
        if (e.key === "Enter") analyzeURL();
    });

    $("#downloadUrlJsonBtn").addEventListener("click", () => {
        if (!state.lastUrlResult) return;
        downloadFile("cybershield-url-report.json", JSON.stringify(state.lastUrlResult, null, 2), "application/json");
    });

    $("#batchInput").addEventListener("input", updateBatchCounter);
    $("#runBatchBtn").addEventListener("click", runBatchScan);
    $("#loadSampleBatchBtn").addEventListener("click", () => {
        const urls = state.samples?.batch_urls || [];
        if (!urls.length) {
            showToast("Sample URL dataset unavailable.");
            return;
        }
        $("#batchInput").value = urls.join("\n");
        updateBatchCounter();
        showToast(`Loaded ${urls.length} sample URLs for batch scanning.`, true);
    });

    $("#exportBatchCsvBtn").addEventListener("click", () => {
        if (!state.lastBatchResult?.results) return;
        const lines = ["URL,Score,Label,Top Signals"];
        for (const r of state.lastBatchResult.results) {
            const sigs = (r.signals || []).map((s) => s.feature).join("; ");
            lines.push(`"${r.url.replace(/"/g, '""')}",${r.score},"${r.label}","${sigs.replace(/"/g, '""')}"`);
        }
        downloadFile("cybershield-batch-report.csv", lines.join("\n"), "text/csv");
    });

    $("#messageAnalyzeBtn").addEventListener("click", analyzeMessage);

    // File input & drag-and-drop
    const fileInput = $("#fileInput");
    const dropzone = $("#dropzone");

    fileInput.addEventListener("change", () => {
        const file = fileInput.files[0];
        $("#selectedFileLabel").textContent = file
            ? `Selected: ${file.name} (${(file.size / 1024).toFixed(2)} KB)`
            : "No file selected • Max size 10 MB • Analyzed in memory only";
    });

    dropzone.addEventListener("dragover", (e) => {
        e.preventDefault();
        dropzone.classList.add("dragover");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
    dropzone.addEventListener("drop", (e) => {
        e.preventDefault();
        dropzone.classList.remove("dragover");
        if (e.dataTransfer?.files?.length) {
            fileInput.files = e.dataTransfer.files;
            const file = fileInput.files[0];
            $("#selectedFileLabel").textContent = `Selected: ${file.name} (${(file.size / 1024).toFixed(2)} KB)`;
        }
    });

    $("#scanFileBtn").addEventListener("click", () => scanSelectedFile());

    $("#demoCleanFileBtn").addEventListener("click", () => {
        const content = "CyberShield AI Project Notes\nStatus: Clean text document\nPrepared for college presentation.\n";
        const file = new File([content], "presentation_notes.txt", { type: "text/plain" });
        $("#selectedFileLabel").textContent = `Simulated: ${file.name} (${file.size} bytes)`;
        scanSelectedFile(file);
    });

    $("#demoSpoofedFileBtn").addEventListener("click", () => {
        // Safe synthetic payload starting with MZ bytes + benign string IOCs for static detection demo
        const payload = "MZ\x90\x00SYNTHETIC_TEST_ONLY powershell.exe -EncodedCommand ZWNobyB0ZXN0 http://evil-c2.xyz/payload";
        const file = new File([payload], "quarterly_invoice.pdf", { type: "application/pdf" });
        $("#selectedFileLabel").textContent = `Simulated: ${file.name} (${file.size} bytes)`;
        scanSelectedFile(file);
    });

    $("#historyFilter").addEventListener("change", renderHistoryTable);

    $("#exportHistoryCsvBtn").addEventListener("click", () => {
        const lines = ["ID,Module,Target,Score,Label,Signals,CreatedAt"];
        for (const item of state.history) {
            const sigs = (item.signals || []).join("; ");
            lines.push(`${item.id},"${item.scan_type}","${String(item.target).replace(/"/g, '""')}",${item.score},"${item.label}","${sigs.replace(/"/g, '""')}","${item.created_at}"`);
        }
        downloadFile("cybershield-history.csv", lines.join("\n"), "text/csv");
    });

    $("#clearHistoryBtn").addEventListener("click", async () => {
        try {
            await apiRequest("/api/history", { method: "DELETE" });
            state.history = [];
            renderHistoryTable();
            refreshDashboard();
            showToast("Scan history cleared.", true);
        } catch (err) {
            showToast(err.message);
        }
    });

    $("#exportReportBtn").addEventListener("click", async () => {
        try {
            const [statsData, histData] = await Promise.all([
                apiRequest("/api/stats"),
                apiRequest("/api/history?limit=100"),
            ]);
            const bundle = {
                generated_at: new Date().toISOString(),
                stats: statsData.stats,
                history: histData.history,
            };
            downloadFile("cybershield-soc-report.json", JSON.stringify(bundle, null, 2), "application/json");
        } catch (err) {
            showToast(err.message);
        }
    });

    $("#printReportBtn").addEventListener("click", () => window.print());

    initSamplesAndIntel();
    refreshDashboard();
});
