# Changelog

## 1.0.2 — 2026-12-24
- Fixed: the release ZIP had no `_data/` folder, so a normal installation got neither the payment page template nor the phrases. The ZIP now also has the `upload/` folder that "Install/upgrade from archive" requires, and correct file hashes.
- Fixed: the payment page template had syntax that XenForo does not compile.
- Fixed: the network selection step (projects with several networks) opened a page that does not exist.
- Fixed: the payment page could not read the payment status, so it never noticed a completed transfer. After payment the user now returns to the forum page.
- Fixed: transaction hash form (pool + txid projects) sent the hash to the wrong address and refused hashes that start with `0x`.
- Fixed: after a page reload the amount, QR code and transaction hash form were missing.
- Fixed: paying again after expiry returned the expired payment. A new attempt uses `XF-{id}-r{8 hex}`.
- Webhook handling and signature checks are unchanged.

## 1.0.1 — 2026-03-07
- Fixed QR code visibility on light backgrounds (standard black-on-white QR)

## 1.0.0 — 2026-02-19
- Initial release
- Multi-network support: TRC20, BEP20, ERC20, Polygon, Arbitrum
- Multi-token support: USDT + USDC
- Network/token selector on payment page
- QR code generation for payment addresses
- Real-time payment status polling
- Webhook signature verification (HMAC-SHA256)
- Static wallet support (dedicated + pool modes)
- XenForo 2.2+ payment provider integration
