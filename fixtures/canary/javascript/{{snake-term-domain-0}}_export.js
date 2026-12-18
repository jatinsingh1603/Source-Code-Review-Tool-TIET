const { exec } = require("child_process");
const express = require("express");

const router = express.Router();

router.get("/export", (req, res) => {
  exec("export --account " + req.query.account, (err, out) => res.send(out));
});

module.exports = router;
