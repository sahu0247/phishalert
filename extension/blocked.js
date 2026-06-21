document.addEventListener("DOMContentLoaded", () => {
  // Parse URL search parameters
  const params = new URLSearchParams(window.location.search);
  const blockedUrl = params.get("url") || "Unknown URL";
  const status = params.get("status") || "dangerous";
  const reasonsJSON = params.get("reasons") || "[]";

  let reasons = [];
  try {
    reasons = JSON.parse(reasonsJSON);
  } catch (e) {
    reasons = ["Suspicious site heuristics triggered"];
  }

  // Extract hostname for bypass operations
  let hostname = "";
  try {
    hostname = new URL(blockedUrl).hostname.toLowerCase();
  } catch (e) {
    hostname = blockedUrl;
  }

  // Populate HTML elements
  const urlEl = document.getElementById("blocked-url");
  const statusEl = document.getElementById("threat-status");
  const reasonsListEl = document.getElementById("reasons-list");

  urlEl.textContent = blockedUrl;
  urlEl.title = blockedUrl;
  statusEl.textContent = status;
  
  if (status === "suspicious") {
    statusEl.className = "detail-value status-badge suspicious";
    document.title = "Security Alert - Website Suspicious";
  } else {
    statusEl.className = "detail-value status-badge";
  }

  // Populate reasons
  reasonsListEl.innerHTML = "";
  if (reasons.length === 0) {
    const li = document.createElement("li");
    li.textContent = "Potential brand spoofing or structural domain anomaly.";
    reasonsListEl.appendChild(li);
  } else {
    reasons.forEach((reason) => {
      const li = document.createElement("li");
      li.textContent = reason;
      reasonsListEl.appendChild(li);
    });
  }

  // Button actions
  document.getElementById("btn-go-back").addEventListener("click", () => {
    // Attempt to navigate backward in browser history
    if (window.history.length > 2) {
      window.history.go(-2); // Skip the blocked navigation trigger
    } else {
      // If there is no back history (e.g. direct link in new tab), redirect to home page or close tab
      window.location.href = "https://www.google.com";
    }
  });

  document.getElementById("btn-bypass").addEventListener("click", () => {
    if (
      confirm(
        `WARNING: Proceeding to this website puts your computer and privacy at risk. Are you sure you want to proceed to ${hostname}?`
      )
    ) {
      // Send bypass exception command to background service worker
      chrome.runtime.sendMessage(
        { action: "bypassDomain", domain: hostname },
        (response) => {
          if (response && response.success) {
            // Navigate the current tab to the original blocked URL
            window.location.href = blockedUrl;
          } else {
            console.error("Failed to whitelist bypass domain in background worker.");
            // Fallback navigation
            window.location.href = blockedUrl;
          }
        }
      );
    }
  });
});
