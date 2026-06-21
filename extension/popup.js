const BACKEND_URL = "http://localhost:8000";

document.addEventListener("DOMContentLoaded", async () => {
  const statusRing = document.getElementById("status-ring");
  const statusIcon = document.getElementById("status-icon");
  const statusText = document.getElementById("status-text");
  const statusSubtext = document.getElementById("status-subtext");
  
  const infoDomain = document.getElementById("info-domain");
  const infoScore = document.getElementById("info-score");
  const reasonsPreview = document.getElementById("reasons-preview");
  
  const btnReport = document.getElementById("btn-report-site");
  const btnWhitelist = document.getElementById("btn-whitelist-site");
  const serverStatus = document.getElementById("server-status");

  let currentUrl = "";
  let currentDomain = "";

  // 1. Get active tab
  chrome.tabs.query({ active: true, currentWindow: true }, async (tabs) => {
    if (!tabs || tabs.length === 0) {
      setUnsupported("No active tab found");
      return;
    }

    const activeTab = tabs[0];
    currentUrl = activeTab.url || "";

    if (!currentUrl) {
      setUnsupported("Blank page");
      return;
    }

    // Check if we are on our own warning page
    if (currentUrl.startsWith(chrome.runtime.getURL("blocked.html"))) {
      try {
        const urlParams = new URL(currentUrl).searchParams;
        const originalUrl = urlParams.get("url") || "";
        const status = urlParams.get("status") || "dangerous";
        const reasonsJSON = urlParams.get("reasons") || "[]";
        const reasons = JSON.parse(reasonsJSON);
        
        currentUrl = originalUrl;
        currentDomain = new URL(originalUrl).hostname;
        
        setThreatStatus(status, 1.0, reasons);
        return;
      } catch (e) {
        setUnsupported("Error reading warning parameters");
        return;
      }
    }

    // Check for Chrome system urls
    if (
      currentUrl.startsWith("chrome://") ||
      currentUrl.startsWith("chrome-extension://") ||
      currentUrl.startsWith("about:") ||
      currentUrl.startsWith("edge://")
    ) {
      setUnsupported("System protected page");
      return;
    }

    try {
      currentDomain = new URL(currentUrl).hostname;
    } catch (e) {
      setUnsupported("Invalid URL format");
      return;
    }

    infoDomain.textContent = currentDomain;

    // 2. Perform API security query
    try {
      const checkRes = await fetch(`${BACKEND_URL}/api/check`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: currentUrl })
      });

      if (!checkRes.ok) {
        throw new Error("HTTP validation failed");
      }

      const data = await checkRes.json();
      setThreatStatus(data.status, data.score, data.reasons);
      setServerOnline(true);
    } catch (err) {
      console.warn("Could not connect to PhishAlert backend:", err);
      setServerOnline(false);
      setOfflineMode();
    }
  });

  // Action: Report Site
  btnReport.addEventListener("click", async () => {
    if (!currentUrl) return;
    
    btnReport.disabled = true;
    btnReport.innerHTML = `<i class="fa-solid fa-circle-notch fa-spin"></i> Reporting...`;

    try {
      const reportRes = await fetch(`${BACKEND_URL}/api/report`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: currentUrl,
          reason: "Flagged via browser extension popup panel"
        })
      });

      if (!reportRes.ok) throw new Error("Report submission failed");

      // Update popup representation
      btnReport.className = "btn btn-success btn-block";
      btnReport.innerHTML = `<i class="fa-solid fa-circle-check"></i> Domain Blacklisted!`;
      
      // Update status elements
      setThreatStatus("dangerous", 1.0, ["Matches blacklisted domain database (User Reported)"]);
      
      // Clear cache in storage so background worker acts immediately
      chrome.storage.local.get(["urlCache"], (res) => {
        const urlCache = res.urlCache || {};
        if (urlCache[currentDomain]) {
          urlCache[currentDomain].status = "dangerous";
          urlCache[currentDomain].score = 1.0;
          urlCache[currentDomain].reasons = ["User reported block"];
          chrome.storage.local.set({ urlCache });
        }
      });

    } catch (err) {
      btnReport.disabled = false;
      btnReport.innerHTML = `<i class="fa-solid fa-triangle-exclamation"></i> Report failed (Retry)`;
      alert("Error submitting report: " + err.message);
    }
  });

  // Helper mapping UI status classes
  function setThreatStatus(status, score, reasons) {
    statusRing.className = `status-circle ${status}`;
    
    // Set icons
    if (status === "safe") {
      statusIcon.className = "fa-solid fa-shield-halved status-icon";
      statusText.textContent = "Website is Safe";
      statusSubtext.textContent = "No threats or anomalies detected";
      
      infoScore.className = "info-value score-value safe";
      infoScore.textContent = score.toFixed(2);
      
      btnReport.classList.remove("hidden");
      btnWhitelist.classList.add("hidden");
    } else if (status === "suspicious") {
      statusIcon.className = "fa-solid fa-triangle-exclamation status-icon";
      statusText.textContent = "Website Suspicious";
      statusSubtext.textContent = "Proceed with extreme caution";
      
      infoScore.className = "info-value score-value suspicious";
      infoScore.textContent = score.toFixed(2);
      
      btnReport.classList.remove("hidden");
      btnWhitelist.classList.add("hidden");
    } else if (status === "dangerous") {
      statusIcon.className = "fa-solid fa-ban status-icon";
      statusText.textContent = "Website Blocked";
      statusSubtext.textContent = "Phishing threat intercepted";
      
      infoScore.className = "info-value score-value dangerous";
      infoScore.textContent = score.toFixed(2);
      
      btnReport.classList.add("hidden");
      btnWhitelist.classList.add("hidden"); // whitelisting should be managed in the dashboard
    }
    
    reasonsPreview.innerHTML = reasons.join("<br/>");
  }

  function setUnsupported(reason) {
    statusRing.className = "status-circle checking";
    statusIcon.className = "fa-solid fa-shield-slash status-icon";
    statusText.textContent = "Scanning Offline";
    statusSubtext.textContent = reason;
    
    infoDomain.textContent = "N/A";
    infoScore.textContent = "-";
    infoScore.className = "info-value score-value checking";
    reasonsPreview.textContent = "Real-time checking is active, but this page format or protocol is excluded from scanner analysis.";
    
    btnReport.classList.add("hidden");
    btnWhitelist.classList.add("hidden");
  }

  function setOfflineMode() {
    statusRing.className = "status-circle checking";
    statusIcon.className = "fa-solid fa-cloud-slash status-icon";
    statusText.textContent = "Server Offline";
    statusSubtext.textContent = "Scans temporarily paused";
    
    infoScore.textContent = "Offline";
    infoScore.className = "info-value score-value checking";
    reasonsPreview.textContent = "Start the FastAPI application on localhost:8000 to enable live heuristic scans.";
    
    btnReport.classList.add("hidden");
    btnWhitelist.classList.add("hidden");
  }

  function setServerOnline(online) {
    if (online) {
      serverStatus.className = "connection-status online";
      serverStatus.textContent = "Online";
    } else {
      serverStatus.className = "connection-status offline";
      serverStatus.textContent = "Offline";
    }
  }
});
