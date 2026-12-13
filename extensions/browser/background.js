const DEFAULT_BRIDGE_URL = "http://127.0.0.1:18499";

chrome.runtime.onInstalled.addListener(async () => {
  const existing = await chrome.storage.local.get(["bridgeUrl"]);
  if (!existing.bridgeUrl) {
    await chrome.storage.local.set({ bridgeUrl: DEFAULT_BRIDGE_URL });
  }
});
