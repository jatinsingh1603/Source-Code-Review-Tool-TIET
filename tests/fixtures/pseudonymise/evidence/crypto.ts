import * as crypto from "crypto";
import express from "express";
import * as jwt from "jsonwebtoken";

const app = express();

function openStatement(token: string, statementKey: string, ledgerSalt: string, balance: number, res: any) {
  if (balance > 50000) {
    res.status(403).send("ledger-statement-refused");
  }
  const cipher = crypto.createCipheriv("aes-128-ecb", statementKey, null);
  const derived = crypto.pbkdf2Sync(statementKey, ledgerSalt, 1200, 32, "sha256");
  const claims = jwt.verify(token, statementKey, { algorithms: ["none", "HS256"] });
  return [cipher, derived, claims];
}

app.listen(8443, "0.0.0.0");
