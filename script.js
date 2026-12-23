
const menuBtn = document.getElementById("menuBtn");
const navLinks = document.getElementById("navLinks");

if (menuBtn && navLinks) {
    menuBtn.onclick = function() {
        navLinks.classList.toggle("show");
    };
}

const scanBtn = document.querySelector(".scan-btn");
const userInput = document.getElementById("userInput");
const resultBox = document.querySelector(".result-box");

function escapeHTML(text) {
    return String(text).replace(/[&<>"']/g, function(char) {
        return {
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#039;"
        }[char];
    });
}

function scrollToResults() {
    resultBox.scrollIntoView({
        behavior: "smooth",
        block: "start"
    });
}

if (scanBtn && userInput && resultBox) {

    scanBtn.onclick = async function() {

        let message = userInput.value.trim();

        if (message === "") {
            resultBox.innerHTML = `
                <h2>Analysis Results</h2>
                <p>Please enter a message or URL.</p>
            `;
            scrollToResults();
            return;
        }

        scanBtn.disabled = true;
        scanBtn.innerText = "Analysing...";

        try {

            let response = await fetch("scan.php", {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    message: message
                })
            });

            let data = await response.json();

            if (!response.ok) {
                throw new Error(data.error || "Unable to analyse message.");
            }

            let score = Math.max(
                0,
                Math.min(100, Number(data.score) || 0)
            );

            let risk = String(data.risk || "LOW RISK")
                .toLowerCase()
                .split(" ")[0];

            if (!["low", "medium", "high"].includes(risk)) {
                risk = "low";
            }

            let messageFindings = data.messageFindings || [];
            let urlWarnings = data.urlWarnings || [];
            let bonuses = data.combinationBonuses || [];

            let findings = "";

            messageFindings.forEach(function(item) {

                findings += `
                    <div class="finding-item">
                        <b>${escapeHTML(item.category)}</b>
                        <span>+${Number(item.weight) || 0}</span>
                        <p>Matched: ${escapeHTML(
                            (item.matches || []).join(", ")
                        )}</p>
                    </div>
                `;
            });

            urlWarnings.forEach(function(item) {

                findings += `
                    <div class="finding-item">
                        <b>URL Warning</b>
                        <p>${escapeHTML(item)}</p>
                    </div>
                `;
            });

            bonuses.forEach(function(item) {

                findings += `
                    <div class="finding-item">
                        <b>Combination Warning</b>
                        <p>${escapeHTML(item)}</p>
                    </div>
                `;
            });

            if (findings === "") {
                findings = `
                    <p class="no-findings">
                        No predefined warning signs detected.
                    </p>
                `;
            }

            let heading = "No Major Warning Signs";

            if (risk === "medium") {
                heading = "Suspicious Signs Found";
            }

            if (risk === "high") {
                heading = "Potential Scam Detected";
            }

            resultBox.innerHTML = `

                <div class="result-heading">
                    <h2>Analysis Results</h2>
                    <p>SCAMSHIELD SECURITY REPORT</p>
                </div>

                <div class="score-section">

                    <div class="score-circle ${risk}"
                         style="--score: ${score}%">

                        <div class="score-number">
                            <strong>${score}</strong>
                            <small>/ 100</small>
                        </div>

                    </div>

                    <div class="risk-info">

                        <span class="risk-badge ${risk}">
                            ${escapeHTML(data.risk || "LOW RISK")}
                        </span>

                        <h3>${heading}</h3>

                        <p>
                            Risk assessment based on predefined
                            scam patterns.
                        </p>

                    </div>

                </div>

                <div class="score-bar">
                    <div style="width: ${score}%"></div>
                </div>

                <div class="result-stats">

                    <div class="stat-card">
                        <span>RISK SCORE</span>
                        <strong>${score}/100</strong>
                    </div>

                    <div class="stat-card">
                        <span>URLS DETECTED</span>
                        <strong>${Number(data.urlCount) || 0}</strong>
                    </div>

                    <div class="stat-card">
                        <span>THREATS FOUND</span>
                        <strong>${messageFindings.length}</strong>
                    </div>

                </div>

                <div class="detection-section">
                    <h3>Detection Details</h3>
                    ${findings}
                </div>

                <p class="result-disclaimer">
                    This is a rule-based risk estimate,
                    not a guarantee of fraud or safety.
                </p>

            `;

            scrollToResults();

        } catch (error) {

            resultBox.innerHTML = `
                <h2>Analysis Results</h2>
                <p>${escapeHTML(error.message)}</p>
            `;

            scrollToResults();

        }

        scanBtn.disabled = false;
        scanBtn.innerText = "Start Scan →";

    };
}
