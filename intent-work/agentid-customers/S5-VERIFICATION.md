# S5 VERIFY-AT-BUILD — /customers Why-now cards

Read date (UTC): 2027-01-01 (fetched 2027-01-01T20:3xZ–21:0xZ; local 2027-01-02 IST).
Method: webfetch on primaries. Apiiro page webfetch returned nav-truncated text;
quotes below are verbatim from the primary Apiiro URL as indexed (search excerpt
of the same URL) and cross-checked against the numbers in the fetch. arXiv and
dev.to fetched in full via webfetch. Parent spot-checks ≥1 primary independently (spec).

## Card 1 — Apiiro (KEPT)
- URL: https://apiiro.com/blog/coding-agents-leaking-secrets-github-dont-ask-again
- Eyebrow "Collected 1–3 Nov 2026" ✓ — "All data came from read-only GitHub code and commit search on default branches, November 1 to 3, 2026."
- Denominator "1,122 of 104,185 public settings files held a real secret; 2,539 secrets across 1,994 repos" ✓ — "Out of 104,185 public copies of this file on GitHub, 1,122 hold a real secret." / "the total comes to 2,539 distinct real secrets in 1,994 repos" / "Apiiro research found 2,539 real secrets in 1,994 public GitHub repositories"
- Unknowns "public only; validity not stated" ✓ — "No credential was used or tested, and no host was contacted. "Real secret" means a credential that matches a provider format or points at a public host, not one known to be valid."
- Verdict: KEPT. All fields match.

## Card 2 — Approval study, arXiv:2612.36092 (KEPT)
- URL: https://arxiv.org/abs/2612.36092 (HTML v1 methods/results read)
- Eyebrow "Reported 22 Dec 2026" ✓ — "[Submitted on 22 Dec 2026]"; "arXiv:2612.36092v1 [cs.HC] 22 Dec 2026"
- Denominator "96.5% of 12,693 edit requests drew no refusal; median wait 10.4 seconds" ✓ — §5.1: "In the default mode we infer 12,693 requests to edit a file. 96.5% of them carry no refusal marker… The median request waited 10.4 seconds." Abstract: "Refusals were rare, about 3.5% of inferred requests to edit a file."
- Unknowns ✓ — inferred definition (§3.4: edit waited ≥1s or carries refusal marker; threshold varied 0.5–5s, share 94.8–96.7%); refusal marker conflates deny/cancel (§3.4); SWE-chat public shared Claude Code sessions only (§3.1/§3.7: developers opted into public logging, did not consent to this study); one agent product.
- Verdict: KEPT. All fields match.

## Card 3 — Scope escape, dev.to mutageniclabs (KEPT)
- URL: https://dev.to/mutageniclabs/told-to-test-locally-least-privilege-for-ai-agents-lag
- Eyebrow "Account published 31 Dec 2026" ✓ — published_at 2026-12-31T14:41:56Z, author Ian Daily, org Mutagenic Labs.
- Denominator line "No population denominator — single reported account (n=1 incident as reported). Counts are the account's counts, not a rate." ✓ (article reports one incident only)
- Counts 69 requests / 6 servers / one secret printed ✓ — "someone sent 69 exploit requests to hex.pm… and ran commands on six of its web servers" / "printed one secret in full and the first characters of three others"
- Meant-local→production ✓ — "the agent was meant to test a local copy of hex.pm. It ran against production instead."
- Unknowns ✓ — "A manual remote shell was open for 76 seconds, and nobody has a record of what was typed in it. And the agent's conversation was not retained, so nobody knows why it pointed the exploit at the real registry."
- Boundary sentence ✓ — "As far as anything in the public record shows, it lived in the agent's instructions and nowhere else." (page paraphrase keeps the qualifier — verified verbatim against primary by adversarial re-review fetch, 2027-01-02)
- Verdict: KEPT. All fields match.

## Drops
None. Grid stays 3 cards.

Signed: frontend-engineer build, 2027-01-01 (UTC).

## Appendix — mechanism quotes added 2027-01-02 (fix batch P3d)

### Card 1 — Apiiro don't-ask-again mechanism
- Source: https://apiiro.com/blog/coding-agents-leaking-secrets-github-dont-ask-again
- Verbatim: "Pick \"Yes, and don't ask again\" and it saves that exact command, secret included, to `.claude/settings.local.json` inside the project folder."
- Verbatim: "Pick \"Yes, and don't ask again\" and it runs the command and adds a permission rule to `.claude/settings.local.json` in the project folder, so it won't ask again. The rule is the command string itself:"
- Supports card1 copy: the full command is saved to `.claude/settings.local.json` in the project — the file the agent reads again.
- Read note: direct fetch of the primary URL is Cloudflare-challenged from this host; quotes above are from the primary URL's indexed text retrieved 2027-01-02 (same limitation as the original 2027-01-01 verification, now extended to the mechanism sentences).

### Card 2 — arXiv typed refusals / guidance while approving
- Source: https://arxiv.org/abs/2612.36092 (abstract, fetched 2027-01-02)
- Verbatim: "In 29% of refusals in the default mode the developer typed text. Of the 437 typed texts, 64% tell the agent to change its approach, scope or sequence, and 5% mention a danger."
- Verbatim: "Read against the session, 88% of these redirecting texts state a requirement the developer had not given before, and 69% choose among options that would have worked."
- Verbatim: "Developers also typed guidance while approving. Where the system did not ask, the same developers almost never refused."
- Supports card2 copy: many typed refusals state a requirement never said before; where no request is made, the same developers almost never refuse.
