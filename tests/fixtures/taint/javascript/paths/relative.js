const express = require('express');
const fs = require('fs');
const path = require('path');
const app = express();
const ROOT = '/data';

app.get('/a', (req, res) => {
  const p = path.resolve(ROOT, req.query.f);
  const rel = path.relative(ROOT, p);
  if (rel.startsWith('..') || path.isAbsolute(rel)) return res.status(400).end();
  res.send(fs.readFileSync(p));
});
app.get('/b', (req, res) => {
  const p = path.join(ROOT, req.query.f);
  const rel = path.relative(ROOT, p);
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
    res.send(fs.readFileSync(p));
  }
});
app.get('/c', (req, res) => {
  const p = path.resolve(ROOT, req.query.f);
  if (path.relative(ROOT, p).includes('..')) throw new Error('outside');
  res.send(fs.readFileSync(p));
});
app.get('/d', (req, res) => {
  const p = path.resolve(ROOT, req.query.f);
  const rel = path.relative(ROOT, p);
  if (rel.startsWith('..')) {
    console.warn('outside');
  }
  res.send(fs.readFileSync(p)); // taint: http_param.path
});
app.get('/e', (req, res) => {
  const p = path.resolve(ROOT, req.query.f);
  const rel = path.relative(req.query.base, p);
  if (rel.startsWith('..')) return res.status(400).end();
  res.send(fs.readFileSync(p)); // taint: http_param.path
});
app.get('/f', (req, res) => {
  const p = path.resolve(ROOT, req.query.f);
  if (p.indexOf(ROOT + path.sep) !== 0) return res.status(403).end();
  res.send(fs.readFileSync(p));
});
app.get('/g', (req, res) => {
  const p = path.resolve(ROOT, req.query.f);
  if (p.indexOf(ROOT + path.sep) === -1) return res.status(403).end();
  res.send(fs.readFileSync(p)); // taint: http_param.path
});
app.get('/h', (req, res) => {
  const p = path.resolve(ROOT, req.query.f);
  if (p !== ROOT && !p.startsWith(`${ROOT}${path.sep}`)) return res.status(403).end();
  res.send(fs.readFileSync(p));
});
app.get('/i', (req, res) => {
  const name = req.query.f;
  if (name.startsWith('..')) return res.status(400).end();
  res.send(fs.readFileSync(path.join(ROOT, name))); // taint: http_param.path
});
