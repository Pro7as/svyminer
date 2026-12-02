# Security policy

## Reporting a vulnerability

If you find a security issue in `svyminer` — a way to drain the dev fee past the declared window,
a way to inject a different payout address, a crash exploitable from the pool side, or anything
else that affects miner safety — please **do not** open a public GitHub issue first.

Instead, reach out privately through one of the following:

* The pool operator chat on <https://svy.begemod.xyz> (contact details on the pool page).
* The Solvyren project on <https://solvyren.com/>.

Include:

* a short description of the issue and what it lets an attacker do,
* the smallest reproducer you can share,
* the version of `svyminer` and `smw_engine` you tested (git commit or release tag, plus SHA-256
  of the binaries),
* whether it is already being exploited in the wild, as far as you can tell.

We aim to acknowledge reports within 72 hours. A fix will land as soon as it passes review on an
isolated test network; the public release note will credit you by the name you ask us to use
(or stay anonymous, if you prefer).

## Scope

In scope: the Rust wrapper (`svyminer`), the CUDA kernel (`smw_engine`), the published release
binaries on this repository, and the build scripts.

Out of scope: pool server, blockchain consensus rules, third-party hosting, and anything that is
not part of this repository or its releases.

## Sensitive note

Public builds of "svyminer" circulating outside of this repository's Releases page may contain a
different dev fee rate or a different payout address. Compare the binaries you run against
`SHA256SUMS` on the release and the address printed at start-up against the one documented in
[README.md](README.md).
