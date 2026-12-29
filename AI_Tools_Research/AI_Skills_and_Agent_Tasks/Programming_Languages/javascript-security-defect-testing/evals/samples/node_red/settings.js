// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use these settings.
module.exports = { // EXPECT JS-RED-01 JS-RED-02 JS-RED-14
  flowFile: 'flows.json',
  credentialSecret: false, // EXPECT JS-RED-03
  uiPort: 1880,
  uiHost: '0.0.0.0', // EXPECT JS-NET-04
  functionExternalModules: true, // EXPECT JS-RED-05
  functionGlobalContext: { os: require('os') }, // EXPECT JS-RED-05
  externalModules: {
    palette: { allowInstall: true }, // EXPECT JS-RED-12
  },
};
