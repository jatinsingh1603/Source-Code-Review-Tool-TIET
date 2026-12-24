const express = require('express');
const fs = require('fs');
const path = require('path');
const app = express();
const ROOT = '/data';

app.get('/a', (req, res) => {
  const p = path.resolve(ROOT, req.query.f);
  if (!p.startsWith(ROOT + path.sep)) return res.status(400).end();
  res.send(fs.readFileSync(p));
});
app.get('/b', (req, res) => {
  const p = path.join(ROOT, req.query.f);
  if (p.startsWith('/data/')) {
    res.send(fs.readFileSync(p));
  }
});
app.get('/c', (req, res) => {
  const p = ROOT + '/' + req.query.f;
  if (!p.startsWith('/data/')) return res.status(400).end();
  res.send(fs.readFileSync(p)); // taint: http_param.path
});
