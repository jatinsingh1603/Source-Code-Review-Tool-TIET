const express = require('express');
const { escapeHtml, chained, stripped } = require('./html');
const app = express();

app.get('/a', (req, res) => res.send('<h1>' + escapeHtml(req.query.name) + '</h1>'));
app.get('/b', (req, res) => res.send(`<h1>${chained(req.query.name)}</h1>`));
app.get('/c', (req, res) => res.send('<h1>' + stripped(req.query.name) + '</h1>'));
app.get('/d', (req, res) => {
  const name = req.query.name.replace('<', '&lt;').replace('"', '&quot;');
  res.send('<h1>' + name + '</h1>'); // taint: http_param.html
});
app.get('/e', (req, res) => {
  const name = req.query.name.replace(/[<"]/g, (c) => '\\' + c);
  res.send('<h1>' + name + '</h1>'); // taint: http_param.html
});
app.get('/f', (req, res) => {
  res.send('<h1>' + req.query.name.replace(/</g, '&lt;') + '</h1>'); // taint: http_param.html
});
app.get('/g', (req, res) => {
  const name = req.query.name.replace(/[^a-z0-9 ]/gi, '');
  res.send('<h1>' + name + '</h1>');
});
app.get('/h', (req, res) => {
  const name = req.query.name.replace(/[^\w\W]/g, '').replace(/[^ -~]/g, '');
  res.send('<h1>' + name + '</h1>'); // taint: http_param.html
});
app.get('/i', (req, res) => {
  res.send('<h1>' + escapeHtml('x') + req.query.name + '</h1>'); // taint: http_param.html
});
app.get('/j', (req, res) => {
  require('child_process').exec('echo ' + escapeHtml(req.query.name)); // taint: http_param.shell
});
