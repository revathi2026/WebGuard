
const scanForm = document.getElementById("scanForm");

scanForm.addEventListener("submit", async function (event) {
    event.preventDefault();

    const url = document.getElementById("targetUrl").value.trim();
    const status = document.getElementById("scanStatus");
    const resultsSection = document.getElementById("resultsSection");
    const findingsContainer = document.getElementById("findings");

    status.textContent = "Scanning website... Please wait.";
    findingsContainer.innerHTML = "";
    resultsSection.hidden = true;

    try {
        const response = await fetch("/scan", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ url: url })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || "Scan failed.");
        }

        document.getElementById("totalChecks").textContent =
            data.summary.total_checks;

        document.getElementById("passed").textContent =
            data.summary.passed;

        document.getElementById("failed").textContent =
            data.summary.failed;

        document.getElementById("skipped").textContent =
            data.summary.skipped;

        data.findings.forEach(function (finding) {
            const card = document.createElement("div");
            card.className = "finding-card " + finding.status.toLowerCase();

            const name = document.createElement("h4");
            name.textContent = finding.name;

            const details = document.createElement("p");
            details.textContent =
                "Status: " + finding.status +
                " | Severity: " + finding.severity;

            const recommendation = document.createElement("p");
            recommendation.textContent =
                finding.recommendation || "No recommendation provided.";

            card.append(name, details, recommendation);
            findingsContainer.appendChild(card);
        });

        resultsSection.hidden = false;
        status.textContent = "Scan completed successfully!";

    } catch (error) {
        status.textContent = "Error: " + error.message;
    }
});
