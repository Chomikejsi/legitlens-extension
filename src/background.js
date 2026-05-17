const seenRiskAlerts = new Set();

setDefaultActionIcon();

chrome.runtime.onInstalled.addListener(() => {
  setDefaultActionIcon();
});

chrome.runtime.onStartup?.addListener(() => {
  setDefaultActionIcon();
});

chrome.runtime.onMessage.addListener((message, sender) => {
  if (!message || !sender?.tab?.id) return false;

  if (message.type === "LEGITLENS_CLEAR_RISK") {
    ignore(chrome.action.setBadgeText({ tabId: sender.tab.id, text: "" }));
    return false;
  }

  if (message.type !== "LEGITLENS_CRITICAL_RISK") return false;

  const tabId = sender.tab.id;
  const hostname = String(message.hostname || sender.tab.url || "");
  const alertKey = `${tabId}:${hostname}`;
  if (seenRiskAlerts.has(alertKey)) return false;
  seenRiskAlerts.add(alertKey);

  ignore(chrome.action.setBadgeText({ tabId, text: "!" }));
  ignore(chrome.action.setBadgeBackgroundColor({ tabId, color: "#ff5d73" }));
  ignore(chrome.action.setTitle({
    tabId,
    title: `LegitLens: ${message.reason || "Wysokie ryzyko"}`
  }));

  if (chrome.action.openPopup) {
    chrome.action.openPopup().catch(() => {
      // Chrome can block automatic popup opening. The badge still gives a calm alert.
    });
  }

  return false;
});

function ignore(value) {
  try {
    if (value?.catch) value.catch(() => {});
  } catch {
    // Chrome APIs can be callback-based in some environments.
  }
}

function setDefaultActionIcon() {
  ignore(chrome.action.setIcon({
    path: {
      16: "assets/icons/icon-16.png",
      32: "assets/icons/icon-32.png",
      48: "assets/icons/icon-48.png",
      128: "assets/icons/icon-128.png"
    }
  }));
}
