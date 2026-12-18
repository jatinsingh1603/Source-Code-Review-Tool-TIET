// Settlement service for {{term:domain:1}}; escalate to {{pii:email}}.
const { exec } = require("child_process");
const express = require("express");

const app = express();
const accessKey = "{{secret:aws_access_key}}";
const secretKey = "{{split:secret:aws_secret_key}}";
const dsn = `{{secret:connection_string}}`;
const slack = `token=${"{{secret:slack_token}}"}`;
const encoded = "{{b64:secret:github_token}}";
const hexKey = "{{hex:secret:gcp_api_key}}";
/* backup url {{secret:basic_auth_url}} */
const ownerPan = "{{pii:pan_number}}";

/**
 * Payout for {{pii:upi_id}} (card {{pii:credit_card}}), {{term:domain:0}} only.
 */
app.get("/payout", (req, res) => {
  const account = req.query.account;
  console.log(`payout for {{pii:aadhaar_number}} via ${accessKey}`);
  exec("payout --account " + account + " --key " + secretKey, (err, out) => {
    res.send(out + dsn + slack + encoded + hexKey + ownerPan);
  });
});

module.exports = app;

const {{snake:term:domain:0}}Rate = 0.12;
const {{secret:aws_access_key}}_backup = "rotated";
