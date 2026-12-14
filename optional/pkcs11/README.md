# PKCS#11 signer helper (optional module)

`agentid-pkcs11-sign` lets the core sign with an ECDSA P-256 key held in a
PKCS#11 token (HSM, SoftHSM, YubiHSM, CloudHSM) through the shipped
`signer_command` seam. The core stays cgo-free; this module is separate,
like `optional/spire`.

Print the public key once (pin it in `signer_command_public`):

```bash
PKCS11_PIN=... go run . --module /usr/lib/softhsm/libsofthsm2.so \
  --token agentid --key-label gate --print-public-key > /etc/agentid/gate.pub.pem
```

Sign (the contract the core invokes): canonical payload on stdin,
base64url DER signature on stdout.

```bash
echo -n '{"a":1}' | PKCS11_PIN=... go run . --module ... --key-label gate
```

Wrapper config:

```json
{ "signer_command": "/usr/local/bin/agentid-pkcs11-sign",
  "signer_command_args": ["--module", "/usr/lib/softhsm/libsofthsm2.so", "--token", "agentid", "--key-label", "gate"],
  "signer_command_public": "/etc/agentid/gate.pub.pem" }
```

The PIN is read from `PKCS11_PIN` (or `--pin-env NAME`), never argv. The
session logs in, signs, logs out, and closes per invocation.

Tests: unit tests run anywhere; the token test runs when SoftHSM is
installed (`softhsm2` package) and is skipped otherwise. CI installs
SoftHSM for this module.
