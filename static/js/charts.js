// Chart.js setup: renders the severity doughnut and trend line from server-embedded JSON.
document.addEventListener("DOMContentLoaded", () => {
  const severityEl = document.getElementById("severity-data");
  const trendEl = document.getElementById("trend-data");
  if (!severityEl || !trendEl) return;

  const severityData = JSON.parse(severityEl.textContent);
  const trendData = JSON.parse(trendEl.textContent);

  const severityCtx = document.getElementById("severityChart");
  if (severityCtx) {
    new Chart(severityCtx, {
      type: "doughnut",
      data: {
        labels: Object.keys(severityData),
        datasets: [
          {
            data: Object.values(severityData),
            backgroundColor: ["#dc3545", "#fd7e14", "#0dcaf0", "#6c757d"],
          },
        ],
      },
    });
  }

  const trendCtx = document.getElementById("trendChart");
  if (trendCtx) {
    new Chart(trendCtx, {
      type: "line",
      data: {
        labels: trendData.map((t) => t.date),
        datasets: [
          {
            label: "Detections",
            data: trendData.map((t) => t.count),
            borderColor: "#0d6efd",
            tension: 0.3,
          },
        ],
      },
    });
  }
});
