'use strict';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('hmi', { send: (channel, data) => ipcRenderer.send(channel, data) }); // EXPECT JS-ELE-03
