# Owned-domain installer

Static assets for `https://<your-domain>/install/`:

- `install.sh` — copy of `scripts/install.sh` (verifies the cosign-signed
  `SHA256SUMS` of a release, then installs the binary).
- `index.html` — one-page install instructions.

Deploy: publish this directory on any static host mapped to your domain
(GitHub Pages with a custom domain also works). Replace `<your-domain>` in
`index.html` with the real host. Re-copy `install.sh` from `scripts/` if it
changes. Nothing here is live until the domain is pointed at it.
