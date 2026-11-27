# Demo project: "Corner Shop"

Used by [docs/demo-script.md](../../docs/demo-script.md) and the screenshots in the
[user guide](../../docs/user-guide.md). Nothing here is ever run or imported.

- `shop-vulnerable/`: a small Flask API, browser script and Node.js service with 13 deliberate
  problems covering all 11 rules: 2 critical, 8 high and 3 medium findings, two of them
  low-confidence. The payment key in `backend/payments.py` is made up.
- `shop-fixed/`: the same code written safely, with no findings.

Build the demo ZIPs (git-ignored) with `python scripts/make_demo_zips.py`:
`shop-fixed.zip`, `shop.zip` and `shop-malicious.zip` (`shop.zip` plus an entry named
`../../../etc/cron.d/shop-update`, which must be rejected).

`tests/test_demo_flow.py` runs the whole demo through the API, and `tests/test_t3_regression.py`
snapshots every finding here, so an engine change that would alter the demo fails CI.
