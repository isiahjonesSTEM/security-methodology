// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const express = require('express');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const errorhandler = require('errorhandler');
const { ApolloServer } = require('@apollo/server');
const { Server } = require('socket.io');
const valves = require('./valves');

const app = express(); // EXPECT JS-FRM-01 JS-ACC-08
app.use(cookieParser());
app.use(session({ secret: process.env.SESSION_KEY, resave: false, store: valves.sessions, cookie: { httpOnly: true, secure: true } }));
app.use(express.urlencoded({ extended: false, limit: '10kb' }));
app.set('trust proxy', true); // EXPECT JS-NET-10
app.post('/stop', (req, res) => { // EXPECT JS-ACC-14 JS-ACC-01
  valves.reset();
  res.sendStatus(204);
});
app.use(valves.requireLogin);

app.post('/valve', (req, res) => {
  if (!req.cookies.sid) {
    return res.sendStatus(401);
  }
  valves.open(String(req.body.id));
  return res.redirect('/');
});

app.post('/hooks/orders', valves.limit, (req, res) => { // EXPECT JS-CRY-08
  valves.orders.add(String(req.body.id));
  res.sendStatus(204);
});

app.use(errorhandler()); // EXPECT JS-FRM-10

app.use((err, req, res) => { // EXPECT JS-FRM-02
  res.status(500).send(err.stack); // EXPECT JS-LOG-02
});

const graph = new ApolloServer({ typeDefs: valves.types, resolvers: valves.resolvers, introspection: true }); // EXPECT JS-FRM-04

app.listen(8080, '127.0.0.1');

const io = new Server(app);
io.on('connection', (socket) => {
  socket.on('open', (id) => { // EXPECT JS-FRM-05
    valves.open(String(id));
  });
});

app.get('/me', valves.requireLogin, (req, res) => {
  res.set('Cache-Control', 'public, max-age=3600'); // EXPECT JS-FRM-11
  res.json({ user: req.user });
});

app.get('/hello', (req, res) => {
  res.send(`<h1>${req.query.name}</h1>`); // EXPECT JS-DOM-02
});

module.exports = { app, graph };
