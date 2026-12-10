const API_URL = "http://127.0.0.1:5000/api/predict";
const CACHE_TTL_MS = 60_000;

const scanCache = new Map();

function isScannableUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") return false;
    if (!rawUrl.startsWith("http://") && !rawUrl.startsWith("https://")) return false;
    try {
        const parsed = new URL(rawUrl);
        if (
            (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost") &&
            parsed.port === "5000"
        ) {
            return false; // Don't scan the local CyberShield SOC dashboard itself
        }
        return true;
    } catch {
        return false;
    }
}

// Lightweight client-side fallback if local Flask backend is not running
function localFallbackAnalyze(rawUrl) {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase();
    const full = rawUrl.toLowerCase();
    let score = parsed.protocol === "https:" ? 0 : 12;
    const signals = [];

    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host)) {
        score += 40;
        signals.push({ feature: "has_ip_in_host", why: "Host is a raw IP address instead of a domain." });
    }
    if (rawUrl.includes("@")) {
        score += 20;
        signals.push({ feature: "has_at_symbol", why: "'@' symbol present in URL." });
    }
    if (host.startsWith("xn--") || host.includes(".xn--")) {
        score += 20;
        signals.push({ feature: "has_punycode", why: "Punycode detected (possible IDN homograph)." });
    }
    if (/\.(zip|mov|top|xyz|club|tk|ml|ga|cf|gq|click|cfd|sbs)$/.test(host)) {
        score += 18;
        signals.push({ feature: "suspicious_tld", why: "Top-level domain is commonly abused." });
    }
    const keywords = ["login", "verify", "update", "secure", "bank", "wallet", "password", "otp"];
    const hits = keywords.filter((k) => full.includes(k));
    if (hits.length > 0) {
        score += Math.min(28, hits.length * 8);
        signals.push({ feature: "keyword_hits", why: `Phishing keywords found: ${hits.join(", ")}` });
    }

    score = Math.max(0, Math.min(100, score));
    const label = score >= 60 ? "Phishing" : score >= 40 ? "Suspicious" : "Legitimate";
    return {
        ok: true,
        url: rawUrl,
        score,
        label,
        signals,
        offlineFallback: true,
    };
}

async function analyzeWithBackend(rawUrl) {
    const cached = scanCache.get(rawUrl);
    if (cached && Date.now() - cached.ts < CACHE_TTL_MS) {
        return cached.data;
    }

    let result;
    try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 3500);
        const resp = await fetch(API_URL, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url: rawUrl }),
            signal: controller.signal,
        });
        clearTimeout(timer);

        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        result = await resp.json();
        result.offlineFallback = false;
    } catch {
        result = localFallbackAnalyze(rawUrl);
    }

    scanCache.set(rawUrl, { ts: Date.now(), data: result });
    return result;
}

function updateBadge(tabId, result) {
    const score = Number(result.score || 0);
    let color = "#22c55e";
    if (result.label === "Phishing" || score >= 60) color = "#ef4444";
    else if (result.label === "Suspicious" || score >= 40) color = "#f59e0b";

    chrome.action.setBadgeBackgroundColor({ tabId, color });
    chrome.action.setBadgeText({ tabId, text: String(score) });
}

function notifyIfRisky(tabId, result) {
    if (result.score < 40) return;

    const topReasons = (result.signals || [])
        .slice(0, 2)
        .map((s) => s.why || s.feature)
        .join(" ");

    chrome.notifications.create(`cybershield-${tabId}-${Date.now()}`, {
        type: "basic",
        iconUrl: "icons/icon128.png",
        title: `CyberShield AI: ${result.label} (${result.score}/100)`,
        message: topReasons || `Potential fraud/phishing risk detected on ${result.url}`,
        priority: 2,
    });

    chrome.tabs.sendMessage(tabId, {
        type: "CYBERSHIELD_WARNING",
        payload: result,
    }).catch(() => {
        // Content script may not be ready on restricted/early pages
    });
}

async function inspectTab(tabId, rawUrl, force = false) {
    const { autoScanEnabled = true } = await chrome.storage.local.get("autoScanEnabled");
    if (!autoScanEnabled && !force) {
        chrome.action.setBadgeBackgroundColor({ tabId, color: "#64748b" });
        chrome.action.setBadgeText({ tabId, text: "OFF" });
        return null;
    }

    if (!isScannableUrl(rawUrl)) {
        chrome.action.setBadgeText({ tabId, text: "" });
        return null;
    }

    if (force) scanCache.delete(rawUrl);

    const result = await analyzeWithBackend(rawUrl);
    await chrome.storage.local.set({ [`tab_${tabId}`]: { ...result, scannedAt: new Date().toISOString() } });
    updateBadge(tabId, result);
    notifyIfRisky(tabId, result);
    return result;
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.status === "complete" && tab?.url) {
        inspectTab(tabId, tab.url);
    }
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
    try {
        const tab = await chrome.tabs.get(tabId);
        if (tab?.url) inspectTab(tabId, tab.url);
    } catch {
        // Ignore closed tabs
    }
});

chrome.tabs.onRemoved.addListener((tabId) => {
    chrome.storage.local.remove(`tab_${tabId}`);
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg?.type === "RESCAN_TAB" && msg.tabId && msg.url) {
        inspectTab(msg.tabId, msg.url, true).then((res) => sendResponse({ ok: true, result: res }));
        return true;
    }
    return false;
});
