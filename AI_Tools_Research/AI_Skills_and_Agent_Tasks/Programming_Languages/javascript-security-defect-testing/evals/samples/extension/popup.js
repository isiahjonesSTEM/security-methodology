// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
chrome.runtime.onMessage.addListener((message) => { // EXPECT JS-EXT-02
  document.getElementById('title').innerHTML = message.title; // EXPECT JS-EXT-03
});
