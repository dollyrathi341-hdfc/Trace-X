const fileInput = document.getElementById("fileInput");
const browseBtn = document.getElementById("browseBtn");
const uploadBtn = document.getElementById("uploadBtn");
const dropArea = document.getElementById("dropArea");
const fileNames = document.getElementById("fileNames");
const message = document.getElementById("message");

let selectedFiles = [];
let allEvents = [];
let sourceFileCount = 0;
let latestAnalysis = null;

browseBtn.addEventListener("click", () => fileInput.click());

fileInput.addEventListener("change", () => {
    selectedFiles = Array.from(fileInput.files);
    showSelectedFiles();
});

function showSelectedFiles() {
    fileNames.textContent = selectedFiles.length
        ? selectedFiles.map(file => file.name).join(", ")
        : "No files selected";
}

dropArea.addEventListener("dragover", event => {
    event.preventDefault();
    dropArea.style.borderColor = "#53d6c5";
});

dropArea.addEventListener("dragleave", () => {
    dropArea.style.borderColor = "";
});

dropArea.addEventListener("drop", event => {
    event.preventDefault();
    dropArea.style.borderColor = "";
    selectedFiles = Array.from(event.dataTransfer.files);
    showSelectedFiles();
});

uploadBtn.addEventListener("click", async () => {
    if (!selectedFiles.length) {
        message.textContent = "Please select CSV or JSON files.";
        return;
    }

    const formData = new FormData();
    selectedFiles.forEach(file => formData.append("files", file));

    uploadBtn.disabled = true;
    uploadBtn.textContent = "Processing...";
    message.textContent = "Analyzing investigation records...";

    try {
        const response = await fetch("/api/upload", {
            method: "POST",
            body: formData
        });

        const data = await response.json();

        if (!response.ok) throw new Error(data.error || "Upload failed.");

        allEvents = data.events || [];
        latestAnalysis = data;
        sourceFileCount = selectedFiles.length;

        document.getElementById("totalCount").textContent = data.total;
        document.getElementById("validCount").textContent = data.valid_count;
        document.getElementById("invalidCount").textContent = data.invalid_count;
        document.getElementById("fileCount").textContent = sourceFileCount;

        renderTimeline(allEvents);
        renderEvidence(allEvents);
        renderInvalid(data.invalid || []);
        renderIntelligence(data.correlations || [], data.anomalies || []);

        message.textContent = `Processed ${data.total} records successfully.`;

        if (data.errors?.length) {
            message.textContent += " " + data.errors.join(" ");
        }

    } catch (error) {
        message.textContent = error.message;
    } finally {
        uploadBtn.disabled = false;
        uploadBtn.textContent = "Process Investigation →";
    }
});

function renderTimeline(events) {
    const timeline = document.getElementById("timeline");
    timeline.replaceChildren();

    if (!events.length) {
        const empty = document.createElement("div");
        empty.className = "empty-state";
        empty.textContent = "No valid timestamp records found.";
        timeline.appendChild(empty);
        return;
    }

    events.forEach(item => {
        const row = document.createElement("div");
        row.className = "event";

        const time = document.createElement("div");
        time.className = "event-time";
        time.textContent = new Date(item.timestamp).toLocaleString();

        const marker = document.createElement("div");
        marker.className = "event-marker";
        marker.textContent = "●";

        const details = document.createElement("div");

        const title = document.createElement("div");
        title.className = "event-title";
        title.textContent = item.event;

        const entity = item.user || item.entity || "Unknown";
        const ip = item.ip || "Unknown";

        const meta = document.createElement("div");
        meta.className = "event-meta";
        meta.textContent = `User: ${entity} | IP: ${ip}`;

        const source = document.createElement("div");
        source.className = "event-source";
        source.textContent = `Source: ${item.source} | Original row: ${item.row}`;

        details.append(title, meta, source);
        row.append(time, marker, details);
        timeline.appendChild(row);
    });
}

function renderInvalid(records) {
    const container = document.getElementById("invalidRecords");
    container.replaceChildren();

    if (!records.length) {
        container.textContent = "No invalid records detected.";
        return;
    }

    records.forEach(record => {
        const item = document.createElement("div");
        item.className = "invalid-item";
        item.textContent = record.reason;

        const small = document.createElement("small");
        small.textContent = `${record.source} | Row ${record.row}`;

        item.appendChild(small);
        container.appendChild(item);
    });
}

function renderIntelligence(correlations, anomalies) {
    const correlationBox = document.getElementById("correlationResults");
    const anomalyBox = document.getElementById("anomalyResults");

    if (!correlationBox || !anomalyBox) {
        message.textContent = "Intelligence section is missing from HTML.";
        return;
    }

    correlationBox.replaceChildren();
    anomalyBox.replaceChildren();

    if (!correlations.length) {
        correlationBox.textContent = "No repeated user or IP entities found.";
    }

    correlations.forEach(item => {
        const card = document.createElement("div");
        card.className = "intelligence-item";

        const heading = document.createElement("strong");
        heading.textContent = `${item.type}: ${item.value}`;

        const detail = document.createElement("small");
        detail.textContent =
            `${item.count} related events | Sources: ${item.sources.join(", ")}`;

        const badge = document.createElement("span");
        badge.className = "severity";
        badge.textContent = item.cross_source
            ? "CROSS-SOURCE MATCH"
            : "SAME-SOURCE MATCH";

        card.append(heading, detail, badge);
        correlationBox.appendChild(card);
    });

    if (!anomalies.length) {
        anomalyBox.textContent = "No rule-based anomalies detected.";
    }

    anomalies.forEach(item => {
        const card = document.createElement("div");
        card.className = "intelligence-item";

        const heading = document.createElement("strong");
        heading.textContent = item.event;

        const reason = document.createElement("small");
        reason.textContent = item.reason;

        const source = document.createElement("small");
        source.textContent = `Source: ${item.source} | Row: ${item.row}`;

        const badge = document.createElement("span");
        badge.className = "severity " +
            (item.severity === "High" ? "high" :
            item.severity === "Review" ? "review" : "");

        badge.textContent = `${item.severity} PRIORITY`;

        card.append(heading, reason, source, badge);
        anomalyBox.appendChild(card);
    });
}

document.getElementById("searchInput").addEventListener("input", event => {
    const query = event.target.value.toLowerCase();

    renderTimeline(allEvents.filter(item =>
        [item.event, item.user, item.ip, item.source]
            .some(value => String(value || "").toLowerCase().includes(query))
    ));
});

document.getElementById("filterSelect").addEventListener("change", event => {
    if (event.target.value === "unknown") {
        renderTimeline(allEvents.filter(item =>
            (item.user || item.entity || "Unknown") === "Unknown"
        ));
    } else {
        renderTimeline(allEvents);
        renderEvidence(allEvents);
    }
});

document.getElementById("exportBtn").addEventListener("click", () => {
    if (!allEvents.length) {
        message.textContent = "Upload records before exporting.";
        return;
    }

    const headers = ["timestamp", "event", "user", "ip", "source", "row"];

    const rows = allEvents.map(item =>
        headers.map(key =>
            `"${String(item[key] || "").replace(/"/g, '""')}"`
        ).join(",")
    );

    const blob = new Blob(
        [headers.join(",") + "\n" + rows.join("\n")],
        { type: "text/csv" }
    );

    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "trace-x-investigation-timeline.csv";
    link.click();
    URL.revokeObjectURL(url);
});

// TRACE-X: EVIDENCE RECORDS
function renderEvidence(records) {
    const container = document.getElementById("evidenceResults");
    if (!container) return;

    container.replaceChildren();

    if (!records.length) {
        container.textContent = "No evidence records available.";
        return;
    }

    records.forEach((record, index) => {
        const card = document.createElement("details");
        card.className = "evidence-card";

        const summary = document.createElement("summary");
        summary.textContent =
            `${index + 1}. ${record.event} | User: ${record.user || "Unknown"} | IP: ${record.ip || "Unknown"}`;

        const meta = document.createElement("div");
        meta.className = "evidence-meta";
        meta.textContent =
            `Source: ${record.source} | Original Row: ${record.row} | Timestamp: ${record.timestamp}`;

        const originalHeading = document.createElement("strong");
        originalHeading.textContent = "Original Raw Record";

        const raw = document.createElement("pre");
        raw.className = "evidence-raw";
        raw.textContent = JSON.stringify(record.original || {}, null, 2);

        card.append(summary, meta, originalHeading, raw);
        container.appendChild(card);
    });
}

const evidenceSearch = document.getElementById("evidenceSearch");

if (evidenceSearch) {
    evidenceSearch.addEventListener("input", event => {
        const query = event.target.value.toLowerCase();

        const filtered = allEvents.filter(record =>
            [
                record.event,
                record.user,
                record.ip,
                record.device,
                record.source,
                JSON.stringify(record.original || {})
            ].some(value =>
                String(value || "").toLowerCase().includes(query)
            )
        );

        renderEvidence(filtered);
    });
}

// TRACE-X: SIDEBAR NAVIGATION
document.querySelectorAll(".nav-item").forEach(link => {
    link.addEventListener("click", () => {
        document.querySelectorAll(".nav-item").forEach(item =>
            item.classList.remove("active")
        );

        link.classList.add("active");
    });
});

// Update active sidebar item while scrolling
const navSections = [
    { id: "overview", selector: '.nav-item[href="#overview"]' },
    { id: "eventTimeline", selector: '.nav-item[href="#eventTimeline"]' },
    { id: "evidenceRecords", selector: '.nav-item[href="#evidenceRecords"]' }
];

const sectionObserver = new IntersectionObserver(entries => {
    entries.forEach(entry => {
        if (entry.isIntersecting) {
            document.querySelectorAll(".nav-item").forEach(item =>
                item.classList.remove("active")
            );

            const activeLink = document.querySelector(
                `.nav-item[href="#${entry.target.id}"]`
            );

            if (activeLink) activeLink.classList.add("active");
        }
    });
}, { rootMargin: "-20% 0px -65% 0px" });

navSections.forEach(section => {
    const element = document.getElementById(section.id);
    if (element) sectionObserver.observe(element);
});

// ==========================================
// TRACE-X FINAL NAVIGATION
// ==========================================

document.querySelectorAll(".nav-item[data-target]").forEach(button => {

    button.addEventListener("click", () => {

        const targetId = button.dataset.target;
        const target = document.getElementById(targetId);

        if (!target) {
            console.error("Navigation target missing:", targetId);
            return;
        }

        target.scrollIntoView({
            behavior: "smooth",
            block: "start"
        });

        document.querySelectorAll(".nav-item").forEach(item =>
            item.classList.remove("active")
        );

        button.classList.add("active");

        // Remove hash from browser URL
        history.replaceState(
            null,
            "",
            window.location.pathname + window.location.search
        );
    });
});

// Update sidebar highlight while scrolling
const navigationObserver = new IntersectionObserver(entries => {

    entries.forEach(entry => {

        if (entry.isIntersecting) {

            const activeButton = document.querySelector(
                `.nav-item[data-target="${entry.target.id}"]`
            );

            if (activeButton) {

                document.querySelectorAll(".nav-item").forEach(item =>
                    item.classList.remove("active")
                );

                activeButton.classList.add("active");
            }
        }

    });

}, {
    rootMargin: "-15% 0px -70% 0px"
});

["overview", "eventTimeline", "evidenceRecords"].forEach(id => {

    const section = document.getElementById(id);

    if (section) navigationObserver.observe(section);

});

// ==========================================
// TRACE-X EVIDENCE SEARCH
// ==========================================

const evidenceSearchBox = document.getElementById("evidenceSearch");

if (evidenceSearchBox) {

    evidenceSearchBox.addEventListener("input", () => {

        const query = evidenceSearchBox.value.trim().toLowerCase();

        const cards = document.querySelectorAll(
            "#evidenceResults .evidence-card"
        );

        let visibleCount = 0;

        cards.forEach(card => {

            const matches = card.textContent
                .toLowerCase()
                .includes(query);

            card.hidden = !matches;

            if (matches) visibleCount++;

        });

        let emptyMessage = document.getElementById("evidenceNoResults");

        if (!emptyMessage) {

            emptyMessage = document.createElement("div");
            emptyMessage.id = "evidenceNoResults";
            emptyMessage.className = "empty-small";

            document.getElementById("evidenceResults")
                .appendChild(emptyMessage);
        }

        emptyMessage.textContent =
            cards.length > 0 && visibleCount === 0
                ? "No matching evidence records found."
                : "";

        emptyMessage.hidden = visibleCount !== 0 || cards.length === 0;

    });

}


// ==============================================
// TRACE-X PDF EXPORT
// ==============================================

const pdfButton = document.getElementById("exportPdfBtn");

if (pdfButton) {

    pdfButton.addEventListener("click", async () => {

        if (!latestAnalysis || !allEvents.length) {
            message.textContent = "Upload investigation logs before generating PDF.";
            return;
        }

        pdfButton.disabled = true;
        pdfButton.textContent = "Generating PDF...";

        message.textContent = "Preparing investigation report...";

        try {

            const reportData = {
                events: latestAnalysis.events || [],
                invalid: latestAnalysis.invalid || [],
                correlations: latestAnalysis.correlations || [],
                anomalies: latestAnalysis.anomalies || [],
                errors: latestAnalysis.errors || [],
                source_count: sourceFileCount
            };

            const response = await fetch("/api/export-pdf", {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify(reportData)
            });

            if (!response.ok) {

                const errorData = await response.json();
                throw new Error(errorData.error || "PDF generation failed.");

            }

            const blob = await response.blob();

            const url = URL.createObjectURL(blob);

            const link = document.createElement("a");
            link.href = url;
            link.download = "TRACE-X-Investigation-Report.pdf";

            document.body.appendChild(link);
            link.click();
            link.remove();

            setTimeout(() => URL.revokeObjectURL(url), 1000);

            message.textContent = "Investigation PDF report downloaded successfully.";

        } catch (error) {

            message.textContent = "PDF Export Error: " + error.message;

        } finally {

            pdfButton.disabled = false;
            pdfButton.textContent = "Download PDF ↓";

        }

    });

}

