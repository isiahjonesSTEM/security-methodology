'use strict';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const ModbusRTU = require('modbus-serial');

const plc = new ModbusRTU();
const vector = {
  getHoldingRegister: (address) => plc.readHoldingRegisters(address, 1),
  setRegister: async (address, value) => {
    await plc.writeRegister(address, value); // EXPECT JS-EVT-10
  },
};
const server = new ModbusRTU.ServerTCP(vector, { host: '127.0.0.1', port: 8502 }); // EXPECT JS-PRT-09
server.on('socketError', () => server.close());
server.on('error', () => server.close());

module.exports = { server };
