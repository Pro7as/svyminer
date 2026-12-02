# svyminer v0.1.0 — first public release

First public release of the open-source GPU miner for Solvyren (SVY, PoW SMW-16/2048 v1). Rust
wrapper + CUDA kernel, Suprnova-dialect stratum. Linux x86_64 only in this drop — a native Windows
build will follow in v0.2.0.

## Download

| File | Size | SHA-256 |
|---|---|---|
| `svyminer` (musl, static) | 754 464 | `5731561333ce51f3667a1957be9438ee99434a85e80052240146422fcaf60fcb` |
| `smw_engine` (CUDA, sm_86/89/120 + PTX) | 2 862 592 | `c8af4d9ff306c426c1386750c4caed91fe71c590e58de29b892821997533ec51` |
| `vectors.txt` (kernel self-test) | 3 299 | `7035e9faea429b7ecabc3ef7c190ac4c665cd74833a47707bfa76ef6c337b580` |
| `SHA256SUMS` | — | manifest — run `sha256sum -c SHA256SUMS` |

## Quick start

```
chmod +x svyminer smw_engine
./svyminer --pool svy.begemod.xyz:3480 --user SVY5…your_address.rig1
```

See [README.md](https://github.com/Pro7as/svyminer#readme) for the full option list.

## Dev fee — 3 %

In every 600-second window, 18 seconds are mined under the author's pool login
(`SVY5Cr8pJPzQTmdCv2uBhsxHwGViePKuwxQKbXaAtB28vkFM78X`), the remaining 582 seconds — under yours.
The fee is announced in the log on every start-up and disables with `--fee-off` on your own rigs
(plain boolean flag — no argument, no environment variable). Source: [`src/fee.rs`](https://github.com/Pro7as/svyminer/blob/v0.1.0/src/fee.rs).

## Verified

* Independent code audit of the fee logic (`fee.rs`) and the binary: one dev address, exactly
  600 s / 18 s, no hidden second address, `strings` leaks nothing. Release profile: `lto="fat"`,
  `strip=true`, `panic="abort"`, `codegen-units=1`.
* The Linux binary is byte-for-byte equivalent to the one running on the pool team's rigs at
  ~2.14 MH/s per RTX 5080. Build uses `--remap-path-prefix` to scrub local paths.

## What's next (v0.2.0)

* Native Windows build (`svyminer.exe` + `smw_engine.exe` for sm_86/89/120).
* Signed releases.
* Stronger string obfuscation on the fee module.
* Fix doc-comment typo in `src/main.rs:6` ("окно 100 с" → 600 s; the code and tests are already
  600 s, only the doc line is wrong).

## Links

* Pool: <https://svy.begemod.xyz>
* Explorer: <https://scan.solvyren.com/explorer>
* Project: <https://solvyren.com/>
