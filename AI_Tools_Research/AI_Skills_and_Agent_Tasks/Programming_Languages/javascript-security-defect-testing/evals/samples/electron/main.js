'use strict';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const fs = require('fs');
const { app, BrowserWindow, ipcMain, shell } = require('electron');
const { autoUpdater } = require('electron-updater');

app.commandLine.appendSwitch('remote-debugging-port', '9222'); // EXPECT JS-ELE-08

function open() {
  const win = new BrowserWindow({
    webPreferences: { nodeIntegration: true, contextIsolation: false }, // EXPECT JS-ELE-01
  });
  win.loadURL('http://hmi.plant.example/'); // EXPECT JS-ELE-05
  return win;
}

ipcMain.handle('save', (event, name, text) => { // EXPECT JS-ELE-02
  fs.promises.writeFile(name, text).catch(() => app.quit()); // EXPECT JS-FIL-01
});

ipcMain.handle('help', (event, url) => shell.openExternal(url)); // EXPECT JS-ELE-04 JS-ELE-02

autoUpdater.setFeedURL({ provider: 'generic', url: 'http://updates.plant.example/' }); // EXPECT JS-ELE-06

module.exports = { open };
