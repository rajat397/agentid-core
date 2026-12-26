# Activation metric (published measurement, P17-R05)

Measured 2026-12-26 on AMD Ryzen 3 3250U (Linux 6.8.0-163-generic x86_64)
with the locally built `agentid v0.5.0` linux/amd64 binary in a fresh
HOME (`/tmp/opencode/fresh-home`, cold Go caches) via
`agentid quickstart --out <dir>`:

- time to first denied receipt: **7ms** (in-process quickstart; denied
  over-cap call is the first call)
- total quickstart elapsed: 19ms (includes allowed call, bundle export,
  offline verification)
- first denied receipt: `rcp_82cb6668a61786623b78b14f6acc15b1cbff58e1e7b7db87d85637112caa271e`
- method: local loopback httptest downstream only; no account, card,
  hosted service, or network beyond loopback

Re-measure on your machine with the same command; do not reuse this
number for other environments (P17-R05 adversarial row).
