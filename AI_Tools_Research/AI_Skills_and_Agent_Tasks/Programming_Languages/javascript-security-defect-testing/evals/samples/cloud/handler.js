'use strict';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const { DynamoDBDocument } = require('@aws-sdk/lib-dynamodb');
const db = require('./db');

let currentUser;

exports.handler = async (event, context, callback) => { // EXPECT JS-CLD-04 JS-CLD-05
  currentUser = event.user; // EXPECT JS-CLD-03
  for (const record of event.Records) {
    await db.put({ TableName: 'orders', Item: { body: record.body, by: currentUser } });
  }
  callback(null, 'ok');
};

exports.client = DynamoDBDocument;
