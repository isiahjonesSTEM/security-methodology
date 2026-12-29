// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
// A script of a Shelly relay. Its engine knows ES5 and a part of ES6.
HTTPServer.registerEndpoint('heat', function (request, response) { // EXPECT JS-EMB-01
  Shelly.call('Switch.Set', { id: 0, on: true }); // EXPECT JS-EMB-04
  Timer.set(1000, true, function () { response.send(); }); // EXPECT JS-EMB-02
});

Shelly.call('Shelly.Update', { url: 'http://192.0.2.4/script.zip' }); // EXPECT JS-EMB-06

var names = new Map(); // EXPECT JS-EMB-03
names.set('a', 1);
