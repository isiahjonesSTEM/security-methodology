// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
chrome.runtime.onMessageExternal.addListener((message, sender, answer) => { // EXPECT JS-EXT-02
  chrome.storage.local.get(['sites'], (all) => answer(all));
});
