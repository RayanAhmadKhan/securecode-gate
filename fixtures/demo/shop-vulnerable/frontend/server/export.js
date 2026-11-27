// Order export service (demo fixture: deliberately vulnerable, never run).
const { exec } = require("child_process");

function registerExportRoutes(app, db) {
  app.get("/orders", (req, res) => {
    db.query("SELECT * FROM orders WHERE customer = '" + req.query.customer + "'", (err, rows) => {
      res.json(err ? [] : rows);
    });
  });

  app.post("/export", (req, res) => {
    exec(`zip -r exports/${req.body.name}.zip exports/latest`, (err) => {
      res.json({ ok: !err });
    });
  });
}

module.exports = { registerExportRoutes };
