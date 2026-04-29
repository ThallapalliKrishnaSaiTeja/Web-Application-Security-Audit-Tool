const form = document.getElementById("scanForm");
const authType = document.getElementById("auth_type");
const authFields = document.getElementById("authFields");
const tokenWrap = document.getElementById("tokenWrap");
const usernameInput = document.getElementById("username");
const passwordInput = document.getElementById("password");
const tokenInput = document.getElementById("token");

const status = document.getElementById("status");
const statusText = document.getElementById("statusText");
const errorBox = document.getElementById("error");
const results = document.getElementById("results");
const findingsBody = document.getElementById("findingsBody");
const statsGrid = document.getElementById("statsGrid");
const statsSummary = document.getElementById("statsSummary");
const exportActions = document.getElementById("exportActions");
const reportLocation = document.getElementById("reportLocation");
const chartFrame = document.getElementById("chartFrame");
const chartPreview = document.getElementById("chartPreview");
const chartFallback = document.getElementById("chartFallback");
const recentReports = document.getElementById("recentReports");
const scanBtn = document.getElementById("scanBtn");
const stopBtn = document.getElementById("stopBtn");
const clearRecentBtn = document.getElementById("clearRecentBtn");
const exportAllBtn = document.getElementById("exportAllBtn");

let activeJobId = null;
let statusTimer = null;
let recentCache = [];

function setAuthMode() {
    const mode = authType.value;
    authFields.classList.toggle("hidden", mode === "none");

    if (mode === "bearer") {
        tokenWrap.classList.remove("hidden");
        usernameInput.parentElement.classList.add("hidden");
        passwordInput.parentElement.classList.add("hidden");
    } else {
        tokenWrap.classList.add("hidden");
        usernameInput.parentElement.classList.remove("hidden");
        passwordInput.parentElement.classList.remove("hidden");
    }
}

function severityClass(severity) {
    const safe = (severity || "informational").toLowerCase();
    if (["critical", "high", "medium", "low", "informational"].includes(safe)) {
        return safe;
    }
    return "informational";
}

function renderStatistics(scanInfo, summary, executive, statistics, result) {
    const severity = summary.by_severity || {};
    const topType = (statistics && statistics.top_types && statistics.top_types[0]) || null;
    const cards = [
        { label: "Pages scanned", value: `${scanInfo.pages_scanned || 0}` },
        { label: "Forms analyzed", value: `${scanInfo.forms_found || 0}` },
        { label: "Endpoints discovered", value: `${scanInfo.endpoints_found || 0}` },
        { label: "Risk percentage", value: `${statistics?.risk_percentage ?? executive.risk_percentage ?? 0}%` },
        { label: "Security posture", value: statistics?.security_posture || executive.security_posture || "N/A" },
        { label: "Top finding", value: topType ? `${topType.type} (${topType.count})` : "No findings" },
    ];

    statsGrid.innerHTML = cards
        .map(
            (item, index) =>
                `<article class="stat-card" style="animation-delay:${index * 70}ms">` +
                `<p class="stat-label">${item.label}</p>` +
                `<p class="stat-value">${item.value}</p>` +
                `</article>`
        )
        .join("");

    const total = summary.total || 0;
    const critical = severity.Critical || 0;
    const high = severity.High || 0;
    const medium = severity.Medium || 0;
    const low = (severity.Low || 0) + (severity.Informational || 0);
    statsSummary.textContent = `${total} findings | ${critical} critical | ${high} high`;

    if (result?.scan_id) {
        reportLocation.textContent = `Stored as scan bundle ${result.scan_id} inside the server reports folder.`;
        reportLocation.classList.remove("hidden");
    }

    if (result?.exports) {
        const links = [
            { label: "HTML report", href: result.exports.html },
            { label: "JSON report", href: result.exports.json },
            { label: "PDF report", href: result.exports.pdf },
            { label: "CSV findings", href: result.exports.csv },
            { label: "Console report", href: result.exports.text },
            { label: "Chart image", href: result.exports.chart },
            { label: "Manifest", href: result.exports.manifest },
            { label: "ZIP bundle", href: result.exports.bundle },
        ];

        exportActions.innerHTML = links
            .map(
                (item) =>
                    item.href
                        ? `<a class="export-btn" href="${item.href}" download>${item.label}</a>`
                        : ""
            )
            .join("");
    } else {
        exportActions.innerHTML = "";
        reportLocation.classList.add("hidden");
    }

    if (result?.exports?.chart) {
        chartPreview.src = result.exports.chart;
        chartFrame.classList.remove("hidden");
        chartFallback.classList.add("hidden");
    } else {
        chartFrame.classList.add("hidden");
        chartFallback.classList.remove("hidden");
    }
}

function renderFindings(vulns) {
    if (!Array.isArray(vulns) || vulns.length === 0) {
        findingsBody.innerHTML =
            '<tr><td colspan="5">No vulnerabilities found for this scan configuration.</td></tr>';
        return;
    }

    findingsBody.innerHTML = vulns
        .map(
            (v) =>
                `<tr>` +
                `<td><span class="badge ${severityClass(v.severity)}">${v.severity || "Informational"}</span></td>` +
                `<td>${v.type || "Unknown"}</td>` +
                `<td>${v.url || ""}</td>` +
                `<td>${v.parameter || ""}</td>` +
                `<td>${v.evidence || "Evidence not captured by this check."}</td>` +
                `</tr>`
        )
        .join("");
}

function renderRecentReports(reports) {
    recentCache = Array.isArray(reports) ? reports : [];

    if (!Array.isArray(reports) || reports.length === 0) {
        recentReports.innerHTML = '<p class="empty-state">No saved reports yet. Run a scan to create one.</p>';
        return;
    }

    recentReports.innerHTML = reports
        .map((report) => {
            const reportExports = [
                { label: "HTML", href: report.files?.html },
                { label: "JSON", href: report.files?.json },
                { label: "PDF", href: report.files?.pdf },
                { label: "CSV", href: report.files?.csv },
                { label: "TXT", href: report.files?.text },
                { label: "Manifest", href: report.files?.manifest },
                { label: "ZIP", href: report.bundle },
            ]
                .filter((item) => Boolean(item.href))
                .map((item) => `<a href="${item.href}" download>${item.label}</a>`)
                .join("");

            return (
                `<article class="recent-report">` +
                `<div class="recent-meta">` +
                `<p class="recent-target">${report.target_url || "N/A"}</p>` +
                `<p class="recent-sub">${report.created_at || "Unknown time"} • ${report.findings || 0} findings</p>` +
                `</div>` +
                `<span class="recent-badge">${report.security_posture || "N/A"}</span>` +
                `<div class="recent-actions">` +
                `<button type="button" class="ghost-btn mini delete-recent" data-scan-id="${report.scan_id}">Delete</button>` +
                `</div>` +
                `<div class="recent-links">${reportExports}</div>` +
                `</article>`
            );
        })
        .join("");
}

async function loadRecentReports() {
    try {
        const response = await fetch("/api/reports/recent?limit=20");
        const data = await response.json();
        if (data.ok) {
            renderRecentReports(data.reports);
        }
    } catch (error) {
        recentReports.innerHTML = '<p class="empty-state">Recent reports could not be loaded.</p>';
    }
}

function downloadFile(filename, contents, mimeType = "application/json") {
    const blob = new Blob([contents], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
}

function resetScanControls() {
    scanBtn.disabled = false;
    stopBtn.classList.add("hidden");
    activeJobId = null;
    if (statusTimer) {
        clearTimeout(statusTimer);
        statusTimer = null;
    }
}

async function pollScanStatus() {
    if (!activeJobId) {
        return;
    }

    try {
        const response = await fetch(`/api/scan/status/${encodeURIComponent(activeJobId)}`);
        const data = await response.json();

        if (!response.ok || !data.ok) {
            throw new Error(data.error || "Could not fetch scan status.");
        }

        const job = data.job;
        if (job.status === "queued") {
            statusText.textContent = "Scan queued. Waiting to start...";
            statusTimer = setTimeout(pollScanStatus, 1200);
            return;
        }

        if (job.status === "running") {
            statusText.textContent = job.stop_requested
                ? "Stopping scan, waiting for the current check to finish..."
                : "Scanning in progress...";
            statusTimer = setTimeout(pollScanStatus, 1200);
            return;
        }

        if (job.status === "completed") {
            const result = job.result;
            renderStatistics(result.scan_info, result.summary, result.executive_summary, result.statistics, result);
            renderFindings(result.vulnerabilities);
            await loadRecentReports();
            results.classList.remove("hidden");
            status.classList.add("hidden");
            resetScanControls();
            return;
        }

        if (job.status === "cancelled") {
            errorBox.textContent = job.error || "Scan was stopped.";
            errorBox.classList.remove("hidden");
            status.classList.add("hidden");
            resetScanControls();
            return;
        }

        errorBox.textContent = job.error || "Scan failed.";
        errorBox.classList.remove("hidden");
        status.classList.add("hidden");
        resetScanControls();
    } catch (error) {
        errorBox.textContent = error.message;
        errorBox.classList.remove("hidden");
        status.classList.add("hidden");
        resetScanControls();
    }
}

function payloadFromForm() {
    return {
        target: document.getElementById("target").value.trim(),
        max_depth: Number(document.getElementById("max_depth").value),
        delay: Number(document.getElementById("delay").value),
        auth_type: authType.value,
        username: usernameInput.value,
        password: passwordInput.value,
        token: tokenInput.value,
        fast_scan: document.getElementById("fast_scan").checked,
        exclude_low: document.getElementById("exclude_low").checked,
    };
}

async function submitScan(event) {
    event.preventDefault();

    if (activeJobId) {
        return;
    }

    errorBox.classList.add("hidden");
    results.classList.add("hidden");
    status.classList.remove("hidden");
    statusText.textContent = "Starting scan...";
    scanBtn.disabled = true;
    stopBtn.classList.remove("hidden");

    try {
        const response = await fetch("/api/scan/start", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payloadFromForm()),
        });

        const data = await response.json();
        if (!response.ok || !data.ok) {
            throw new Error(data.error || "Scan request failed.");
        }

        activeJobId = data.job_id;
        statusText.textContent = "Crawling and scanning target. This can take a while for larger websites.";
        await pollScanStatus();
    } catch (error) {
        errorBox.textContent = error.message;
        errorBox.classList.remove("hidden");
        status.classList.add("hidden");
        resetScanControls();
    }
}

async function stopScan() {
    if (!activeJobId) {
        return;
    }

    try {
        const response = await fetch(`/api/scan/stop/${encodeURIComponent(activeJobId)}`, {
            method: "POST",
        });
        const data = await response.json();
        if (!response.ok || !data.ok) {
            throw new Error(data.error || "Could not stop scan.");
        }
        statusText.textContent = "Stop requested. Finishing current step...";
    } catch (error) {
        errorBox.textContent = error.message;
        errorBox.classList.remove("hidden");
    }
}

async function deleteReport(scanId) {
    const confirmed = window.confirm("Delete this recent activity item and all its report files?");
    if (!confirmed) {
        return;
    }

    try {
        const response = await fetch(`/api/reports/${encodeURIComponent(scanId)}`, { method: "DELETE" });
        const data = await response.json();
        if (!response.ok || !data.ok) {
            throw new Error(data.error || "Delete failed.");
        }
        await loadRecentReports();
    } catch (error) {
        errorBox.textContent = error.message;
        errorBox.classList.remove("hidden");
    }
}

async function clearRecentReports() {
    const confirmed = window.confirm("Delete all recent activity and report files?");
    if (!confirmed) {
        return;
    }

    try {
        const response = await fetch("/api/reports", { method: "DELETE" });
        const data = await response.json();
        if (!response.ok || !data.ok) {
            throw new Error(data.error || "Could not clear recent activity.");
        }
        await loadRecentReports();
    } catch (error) {
        errorBox.textContent = error.message;
        errorBox.classList.remove("hidden");
    }
}

function exportRecentActivity() {
    const snapshot = {
        exported_at: new Date().toISOString(),
        total_reports: recentCache.length,
        reports: recentCache,
    };
    downloadFile("recent_activity_export.json", JSON.stringify(snapshot, null, 2));
}

function handleRecentActionsClick(event) {
    const deleteButton = event.target.closest(".delete-recent");
    if (!deleteButton) {
        return;
    }

    const scanId = deleteButton.dataset.scanId;
    if (scanId) {
        deleteReport(scanId);
    }
}

authType.addEventListener("change", setAuthMode);
form.addEventListener("submit", submitScan);
stopBtn.addEventListener("click", stopScan);
clearRecentBtn.addEventListener("click", clearRecentReports);
exportAllBtn.addEventListener("click", exportRecentActivity);
recentReports.addEventListener("click", handleRecentActionsClick);
setAuthMode();
loadRecentReports();
