# Anchoring operations

`agentid anchor` stamps the evidence-sink chain head with the bucket
signer (<code>--sink DIR --signer signer.pem --out anchors.jsonl</code>).
Re-running at an unchanged head is a no-op (dedupe): scheduled runs are
safe, and a stable head does not grow the anchors file.

## systemd loop (recommended)

```ini
# /etc/systemd/system/agentid-anchor.service
[Unit]
Description=agentid evidence anchoring
After=network.target

[Service]
Type=simple
User=agentid
ExecStart=/usr/local/bin/agentid anchor --sink /var/lib/agentid/sink --signer /etc/agentid/anchor-signer.pem --out /var/lib/agentid/anchors.jsonl --interval 1h
Restart=on-failure
RestartSec=30
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/agentid

[Install]
WantedBy=multi-user.target
```

The signer private key stays out of git (mode `0600`, owned by the
service user). Publish the corresponding public key through your normal
configuration channel so verifiers can check stamps offline.

## cron one-shot alternative

```cron
*/15 * * * * agentid anchor --sink /var/lib/agentid/sink --signer /etc/agentid/anchor-signer.pem --out /var/lib/agentid/anchors.jsonl
```

Without `--interval`, `anchor` stamps once and exits; the head-dedupe
makes overlapping schedules harmless. Verify stamps with
`agentid verify-anchor --file anchors.jsonl --ledger <sink receipts>`.
Scheduling itself (unit timers, cron, CI) is operator infrastructure;
the gate ships the loop and the one-shot, not a scheduler.
