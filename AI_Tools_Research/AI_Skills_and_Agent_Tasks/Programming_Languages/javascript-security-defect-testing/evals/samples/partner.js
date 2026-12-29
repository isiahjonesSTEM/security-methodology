'use strict';
// Sample file of the skill. It belongs to modules.js: the two load each other.
const modules = require('./modules');

module.exports.show = (item) => modules.plan(item);
module.exports.stopAll = () => [];
