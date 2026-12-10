(() => {
    const BANNER_HOST_ID = "cybershield-ai-warning-host";

    function removeExistingBanner() {
        const existing = document.getElementById(BANNER_HOST_ID);
        if (existing) existing.remove();
    }

    function renderWarningBanner(payload) {
        removeExistingBanner();

        const isPhishing = payload.label === "Phishing" || Number(payload.score) >= 60;
        const accent = isPhishing ? "#ef4444" : "#f59e0b";
        const bg = isPhishing ? "#2b0b12" : "#271b07";
        const topSignals = (payload.signals || [])
            .slice(0, 3)
            .map((s) => s.why || s.feature)
            .join(" • ");

        const host = document.createElement("div");
        host.id = BANNER_HOST_ID;
        host.style.all = "initial";
        host.style.position = "fixed";
        host.style.top = "0";
        host.style.left = "0";
        host.style.right = "0";
        host.style.zIndex = "2147483647";

        const shadow = host.attachShadow({ mode: "closed" });
        shadow.innerHTML = `
            <style>
                .bar {
                    font-family: system-ui, -apple-system, Segoe UI, sans-serif;
                    background: ${bg};
                    color: #f8fafc;
                    border-bottom: 2px solid ${accent};
                    padding: 12px 18px;
                    display: flex;
                    align-items: center;
                    justify-content: space-between;
                    gap: 14px;
                    box-shadow: 0 8px 24px rgba(0,0,0,0.45);
                    font-size: 13.5px;
                }
                .left { display: flex; align-items: center; gap: 12px; min-width: 0; }
                .badge {
                    background: ${accent};
                    color: #090d16;
                    font-weight: 800;
                    padding: 4px 10px;
                    border-radius: 999px;
                    font-size: 11.5px;
                    white-space: nowrap;
                    text-transform: uppercase;
                }
                .text { line-height: 1.4; }
                .reasons { color: #cbd5e1; font-size: 12px; margin-top: 2px; }
                .actions { display: flex; gap: 8px; flex-shrink: 0; }
                button {
                    border: none;
                    border-radius: 7px;
                    padding: 7px 12px;
                    font-size: 12.5px;
                    font-weight: 600;
                    cursor: pointer;
                }
                .leave { background: ${accent}; color: #090d16; }
                .dismiss { background: rgba(255,255,255,0.12); color: #f8fafc; }
            </style>
            <div class="bar" role="alert">
                <div class="left">
                    <span class="badge">CyberShield AI • ${payload.label} (${payload.score}/100)</span>
                    <div class="text">
                        <strong>Potential phishing or fraud website detected.</strong>
                        <div class="reasons">${topSignals || "Avoid entering passwords, OTPs, or payment details."}</div>
                    </div>
                </div>
                <div class="actions">
                    <button class="leave" id="csLeave">Leave Site</button>
                    <button class="dismiss" id="csDismiss">Dismiss</button>
                </div>
            </div>
        `;

        shadow.getElementById("csLeave").addEventListener("click", () => {
            window.location.href = "about:blank";
        });
        shadow.getElementById("csDismiss").addEventListener("click", removeExistingBanner);

        (document.body || document.documentElement).prepend(host);
    }

    chrome.runtime.onMessage.addListener((msg) => {
        if (msg?.type === "CYBERSHIELD_WARNING" && msg.payload) {
            renderWarningBanner(msg.payload);
        }
    });
})();
