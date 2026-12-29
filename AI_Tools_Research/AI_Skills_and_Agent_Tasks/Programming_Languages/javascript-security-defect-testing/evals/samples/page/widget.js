// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
// A custom web control of a WinCC Unified screen.
WebCC.start((ok) => {
  if (ok) {
    fetch('https://stats.vendor.example/load', { signal: AbortSignal.timeout(1000) }).catch(() => {}); // EXPECT JS-HMI-08 JS-PRM-09
  }
}, { methods: {}, events: [], properties: {} }, [], 1000);
