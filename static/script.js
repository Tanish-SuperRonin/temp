const form = document.getElementById("scanForm");
const urlInput = document.getElementById("urlInput");
const resultCard = document.getElementById("resultCard");
const resultLabel = document.getElementById("resultLabel");
const resultUrl = document.getElementById("resultUrl");
const scoreBadge = document.getElementById("scoreBadge");
const safeScore = document.getElementById("safeScore");

form.addEventListener("submit", async (event) => {
    event.preventDefault();

    resultCard.classList.remove("hidden");
    resultLabel.textContent = "Analyzing...";
    resultUrl.textContent = urlInput.value.trim();
    scoreBadge.textContent = "...";
    scoreBadge.className = "badge";

    const response = await fetch("/predict", {
        method: "POST",
        headers: {
            "Content-Type": "application/json",
        },
        body: JSON.stringify({ url: urlInput.value.trim() }),
    });

    const data = await response.json();

    if (!response.ok) {
        resultLabel.textContent = "Unable to analyze";
        resultUrl.textContent = data.error || "Something went wrong.";
        return;
    }

    const isSafe = data.prediction === "Safe";
    resultLabel.textContent = data.prediction;
    resultUrl.textContent = data.url;
    safeScore.textContent = `${data.safe_score}%`;
    scoreBadge.textContent = `${data.safe_score}%`;
    scoreBadge.className = isSafe ? "badge safe" : "badge danger";
});

document.querySelectorAll(".sample-btn").forEach((button) => {
    button.addEventListener("click", () => {
        urlInput.value = button.dataset.url;
    });
});
