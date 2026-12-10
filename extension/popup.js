const $ = (id) => document.getElementById(id);

let activeTab = null;

function renderResult(data) {
    if (!data) {
        $("scoreVal").textContent = "—";
        $("verdictBadge").textContent = "Idle";
        $("verdictBadge").className = "verdict-pill";
        $("engineStatus").textContent = "Navigate to an http/https site";
        $("signalsList").innerHTML = `<li class="muted">Internal browser pages are skipped.</li>`;
        return;
    }

    $("scoreVal").textContent = data.score;
    $("tabUrl").textContent = data.url;
    $("engineStatus").textContent = data.offlineFallback
        ? "Offline Fallback Engine"
        : "Connected to Local SOC";

    const badge = $("verdictBadge");
    badge.textContent = data.label;
    const cls = data.label === "Phishing"
        ? "verdict-danger"
        : data.label === "Suspicious"
            ? "verdict-warn"
            : "verdict-safe";
    badge.className = `verdict-pill ${cls}`;

    const list = $("signalsList");
    list.replaceChildren();
    const sigs = data.signals || [];
    if (sigs.length === 0) {
        const li = document.createElement("li");
        li.className = "muted";
        li.textContent = "No suspicious URL indicators detected.";
        list.appendChild(li);
    } else {
        for (const s of sigs.slice(0, 5)) {
            const li = document.createElement("li");
            li.textContent = s.why || s.feature;
            list.appendChild(li);
        }
    }
}

document.addEventListener("DOMContentLoaded", async () => {
    const toggle = $("autoScanToggle");
    const { autoScanEnabled = true } = await chrome.storage.local.get("autoScanEnabled");
    toggle.checked = autoScanEnabled;

    toggle.addEventListener("change", async () => {
        await chrome.storage.local.set({ autoScanEnabled: toggle.checked });
        if (activeTab?.id && activeTab?.url) {
            chrome.runtime.sendMessage({ type: "RESCAN_TAB", tabId: activeTab.id, url: activeTab.url }, (resp) => {
                if (resp?.result) renderResult(resp.result);
            });
        }
    });

    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    activeTab = tab;
    if (tab?.url) $("tabUrl").textContent = tab.url;

    if (tab?.id) {
        const key = `tab_${tab.id}`;
        const stored = await chrome.storage.local.get(key);
        if (stored[key]) {
            renderResult(stored[key]);
        } else if (tab.url) {
            chrome.runtime.sendMessage({ type: "RESCAN_TAB", tabId: tab.id, url: tab.url }, (resp) => {
                renderResult(resp?.result || null);
            });
        }
    }

    $("rescanBtn").addEventListener("click", () => {
        if (!activeTab?.id || !activeTab?.url) return;
        $("rescanBtn").textContent = "Scanning...";
        chrome.runtime.sendMessage({ type: "RESCAN_TAB", tabId: activeTab.id, url: activeTab.url }, (resp) => {
            $("rescanBtn").textContent = "Re-scan Tab";
            renderResult(resp?.result || null);
        });
    });

    $("openSocBtn").addEventListener("click", () => {
        chrome.tabs.create({ url: "http://127.0.0.1:5000/" });
    });
});
