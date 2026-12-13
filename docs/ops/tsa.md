# RFC 3161 TSA verification runbook

`agentid verify-tsa` verifies a TimeStampResp entirely in-process
against **pinned** roots — system trust stores are never consulted:

```text
agentid verify-tsa --resp RESP.der --cacert ROOT.pem [--head HEXSHA256]
```

Exit codes: `0` valid, `1` verification or file errors, `2` usage.
With `--head`, the TSTInfo message imprint must equal the given sink
head hash; without it, `--head` checking is skipped and the output says
so. The verifier checks status, imprint (when given), messageDigest,
the CMS signature over signedAttrs, and the signer chain to your pinned
root. It does not prove anything about a TSA's clock quality or your
provider's practices — that trust decision is the pin.

## Provisioning

1. Contract a timestamping authority that issues RFC 3161 responses
   over a channel you control (your code timestamps; deletion of the
   request/response artifacts is your retention decision).
2. Obtain the TSA chain root certificate (PEM) from the provider via a
   trusted channel — never from the response itself.
3. Store the root PEM read-only (e.g. `/etc/agentid/tsa-root.pem`,
   mode `0644`, root-owned) and pass it as `--cacert`.
4. Request a response for your digest with your usual RFC 3161 client,
   then verify: `agentid verify-tsa --resp tsr.der --cacert /etc/agentid/tsa-root.pem --head <head>`.

The repository's test fixtures include one real Sectigo response +
root (`tests/fixtures/tsa-sectigo-*`) proving the verifier against a
production-shaped artifact; that proves the verifier, not a
provisioning relationship for you.

## Rotation

- During a provider rotation window, pin **both** roots (multi-certificate
  PEM is accepted) so in-flight responses verify either way.
- After the window, remove the retired root from the active pin file.
- Keep retired roots in a separate archive file: responses chained to a
  retired root will (correctly) fail against the active pin, and
  historical audits should verify against the archive pin explicitly.
- Re-verify archived responses after any pin change and record the
  outcome with your change ticket; a response that stops verifying is
  an incident-sized signal, not a paperwork issue.

Provisioning, contracting, and rotation cadence are operator policy;
the gate ships the verifier and this runbook, not a TSA relationship.
