// Order export service, fixed (demo fixture, never run).
const { execFile } = require("child_process");

const SAFE_NAME = /^[a-z0-9-]{1,40}$/;

function registerExportRoutes(app, db) {
  app.get("/orders", (req, res) => {
    db.query("SELECT * FROM orders WHERE customer = ?", [req.query.customer], (err, rows) => {
      res.json(err ? [] : rows);
    });
  });

  app.post("/export", (req, res) => {
    if (!SAFE_NAME.test(req.body.name)) {
      res.status(400).json({ ok: false });
      return;
    }
    execFile("zip", ["-r", `exports/${req.body.name}.zip`, "exports/latest"], (err) => {
      res.json({ ok: !err });
    });
  });
}

module.exports = { registerExportRoutes };
