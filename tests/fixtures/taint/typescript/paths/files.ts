import express, { Request, Response } from 'express';
import * as fs from 'fs';
import * as path from 'path';

const app = express();
const ROOT: string = path.resolve('/data');

app.get('/a', (req: Request, res: Response): void => {
  const resolved: string = path.resolve(ROOT, String(req.query.f));
  if (!resolved.startsWith(ROOT + path.sep)) {
    res.status(400).end();
    return;
  }
  fs.createReadStream(resolved).pipe(res);
});
app.get('/b', (req: Request, res: Response): void => {
  const resolved: string = path.resolve(ROOT, String(req.query.f));
  const rel: string = path.relative(ROOT, resolved);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    res.status(400).end();
    return;
  }
  fs.createReadStream(resolved).pipe(res);
});
app.get('/c', (req: Request, res: Response): void => {
  const resolved: string = path.resolve(ROOT, String(req.query.f));
  if (!resolved.startsWith(ROOT)) {
    res.status(400).end();
    return;
  }
  fs.createReadStream(resolved).pipe(res); // taint: http_param.path
});
