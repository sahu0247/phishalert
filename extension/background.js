const BACKEND_URL = "http://localhost:8000";
const CACHE_EXPIRY_MS = 5 * 60 * 1000; // 5 minutes cache for dynamic assessments

// Listen for navigation events in the main frame (frameId: 0)
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  // Only intercept main frame navigation
  if (details.frameId !== 0) return;

  const url = details.url;

  // Ignore internal Chrome protocols and local files
  if (
    url.startsWith("chrome://") ||
    url.startsWith("chrome-extension://") ||
    url.startsWith("about:") ||
    url.startsWith("edge://") ||
    url.startsWith("file://")
  ) {
    return;
  }

  try {
    const domain = new URL(url).hostname.toLowerCase();

    // 1. Check Session Bypass Whitelist
    const storage = await chrome.storage.local.get(["bypassList", "urlCache"]);
    const bypassList = storage.bypassList || [];
    const urlCache = storage.urlCache || {};

    if (bypassList.includes(domain)) {
      console.log(`[PhishAlert] Domain ${domain} bypassed by user exception.`);
      return;
    }

    // 2. Check Cache
    const cached = urlCache[domain];
    const now = Date.now();
    if (cached && (now - cached.timestamp < CACHE_EXPIRY_MS)) {
      if (cached.status === "dangerous" || cached.status === "suspicious") {
        console.log(`[PhishAlert] Blocking cached threat: ${domain}`);
        blockTab(details.tabId, url, cached.status, cached.reasons);
      } else {
        updateBadge(details.tabId, "safe");
      }
      return;
    }

    // 3. Query Backend API
    updateBadge(details.tabId, "loading");
    
    const response = await fetch(`${BACKEND_URL}/api/check`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: url })
    });

    if (!response.ok) {
      throw new Error(`API returned status ${response.status}`);
    }

    const data = await response.json();

    // Cache the result
    urlCache[domain] = {
      status: data.status,
      score: data.score,
      reasons: data.reasons,
      timestamp: now
    };
    await chrome.storage.local.set({ urlCache });

    // Handle Interception
    if (data.status === "dangerous" || data.status === "suspicious") {
      console.log(`[PhishAlert] Intercepted dangerous site: ${domain}. Score: ${data.score}`);
      blockTab(details.tabId, url, data.status, data.reasons);
    } else {
      updateBadge(details.tabId, "safe");
    }

  } catch (error) {
    console.warn("[PhishAlert] Threat check failed. Proceeding with caution. Error:", error);
    updateBadge(details.tabId, "error");
  }
});

// Helper function to redirect tab to blocked layout
function blockTab(tabId, originalUrl, status, reasons) {
  const blockedUrl = chrome.runtime.getURL(
    `blocked.html?url=${encodeURIComponent(originalUrl)}&status=${status}&reasons=${encodeURIComponent(JSON.stringify(reasons))}`
  );
  chrome.tabs.update(tabId, { url: blockedUrl });
  updateBadge(tabId, status);
}

// Update Extension Icon Badge
function updateBadge(tabId, status) {
  let text = "";
  let color = "#00d2ff";

  if (status === "safe") {
    text = "OK";
    color = "#10b981";
  } else if (status === "suspicious") {
    text = "WARN";
    color = "#f59e0b";
  } else if (status === "dangerous") {
    text = "BLOK";
    color = "#ef4444";
  } else if (status === "loading") {
    text = "...";
    color = "#0066ff";
  } else if (status === "error") {
    text = "OFF";
    color = "#64748b";
  }

  chrome.action.setBadgeText({ tabId, text });
  chrome.action.setBadgeBackgroundColor({ tabId, color });
}

// Handle message channels (e.g. from popups or block pages)
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.action === "bypassDomain") {
    const domain = message.domain.toLowerCase();
    chrome.storage.local.get(["bypassList"], (result) => {
      const bypassList = result.bypassList || [];
      if (!bypassList.includes(domain)) {
        bypassList.push(domain);
        chrome.storage.local.set({ bypassList }, () => {
          console.log(`[PhishAlert] Added ${domain} to temporary session bypass.`);
          sendResponse({ success: true });
        });
      } else {
        sendResponse({ success: true });
      }
    });
    return true; // Keep message channel open for async response
  }
  
  if (message.action === "getBypassList") {
    chrome.storage.local.get(["bypassList"], (result) => {
      sendResponse({ bypassList: result.bypassList || [] });
    });
    return true;
  }
});
