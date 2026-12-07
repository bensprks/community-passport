# Spartan–WHIR and LeanVM on Monad

This benchmark tests the RSA-2048/SHA-256 workload of a private email enrollment and the cost of verifying a recursive LeanVM proof on Monad. Both programs run outside Passport and use synthetic or public upstream data.

**Decision.** The synthetic RSA proof verified on Monad at **9.87M gas** with **98,052 bytes** of calldata. Spartan–WHIR’s inner prover looks promising. The **71.8 s / 15.4 GB** LeanVM recursion stage misses the 30 s / 4 GB laptop target, even before a full Gmail enrollment. Keep this path as a benchmark and investigate cheaper recursion before production integration.

## Results

Host was a 16-core Apple M3 Max with 48 GB RAM. The Spartan runner used four Rayon threads and three proving repetitions per header size. The LeanVM control reported 16 effective threads. Gas was measured from submitted transactions on a local Monad Anvil node with the transaction gas limit enabled. [Raw results](measurements.json)

| Path | Workload | Proving | Bytes | Gas | Cost at 100 gwei |
| --- | --- | ---: | ---: | ---: | ---: |
| [PR #2 Circom/Groth16](https://github.com/bensprks/community-passport/pull/2) | Gmail fixture plus enrollment | Unmeasured | 256 proof / 932 call | 2,656,111 enrollment function, plus transaction overhead | ~0.27 MON |
| [PR #3 Noir/UltraHonk](https://github.com/bensprks/community-passport/pull/3) | Gmail fixture plus enrollment | 0.62 s witness + 1.08 s native prove | 9,920 proof / 10,276 call | 5,996,421 enrollment function, plus transaction overhead | ~0.60 MON |
| Spartan–WHIR DirectSparse | 128-byte signed header, RSA-2048 | 1.043 s witness + **0.263 s** median prove | 1.226 MB inner proof | Native verification | Local CPU |
| Spartan–WHIR DirectSparse | 1,024-byte signed header, RSA-2048 | 0.328 s witness + **0.376 s** median prove | 1.229 MB inner proof | Native verification | Local CPU |
| Spartan–WHIR SPARK | Two 128-byte signed-header statements, RSA-2048 | **2.13–2.16 s** inner prove each, about **13 s** each with setup, verification and export | ~2.11 MB each as canonical guest input | Native verification | Local CPU |
| LeanVM recursive control | Two upstream Privacy Pools statements | **72.1 s** across five proving layers, **14.98 GB** peak RSS | 116,301 bytes for the fresh native terminal proof | Native verification | Local CPU |
| **Spartan–WHIR + LeanVM** | **Two synthetic RSA-2048 statements** | **71.8 s recursion**, plus ~2.14 s per inner proof | **98,052 calldata** | **9,867,941** receipt / **10,361,339** submitted limit | **1.0361 MON** |
| LeanVM Solidity terminal control | Separate published upstream fixture | Archived proof | 99,044 calldata | 9,886,528 receipt / 10,380,855 submitted limit | 1.0381 MON |
| [Standalone WHIR on EVM](https://github.com/ethereum/sol-whir-p3#latest-measurements) | Published dense quintic polynomial opening | Different workload | ~54 KB calldata | ~2.97M Anvil transaction | — |
| [Direct Stwo prototype](https://upd.io/docs/privacy/circle-stark-verifier) | Published small withdrawal circuit, three FRI queries | ~2 ms Rust proof | ~5 KB calldata | ~20M EVM verification | — |
| [Binius64 Solidity prototype](https://github.com/hooperben/binius-solidity-verifier/blob/main/docs/SOUNDNESS.md) | Published Keccak preimage | Different workload | — | ~2.48B EVM gas | — |

The legacy call sizes are ABI calculations for the checked-in fixtures. Their enrollment gas and times are from the PRs. The Spartan proof and SPARK guest input sizes are local transport sizes. Each LeanVM call includes the selector. The RSA-specific verifier deployment used 12,773,650 gas. Adding Passport’s adapter, registry lookup, and enrollment remains outside these measurements. The cost column uses the submitted gas limit for the measured Monad fixture and the original estimates for the PRs. [Monad fee policy](https://docs.monad.xyz/developer-essentials/gas-pricing)

### Where the time and gas go

- **Short protected payload.** An exact challenge inside a signed header can omit body hashing when the statement is explicitly about signed headers. In the synthetic test, reducing the signed header from 1,024 to 128 bytes takes the relation from 899,581 to 597,629 constraints and cuts median DirectSparse proving time by 30%. Proving-only peak RSS falls from 0.67 GB to 0.50 GB. Cold proving-key files are still 212 MB and 126 MB respectively. This motivates a narrow parser and a native prototype. Measure the actual signed headers added by Gmail to see how much of the gain survives.
- **Recursive prover.** The two SPARK proofs pass native verification with the 116-bit configuration. The published LeanVM terminal profile targets 100 bits per component and its manifest marks full composition security unestablished. The control test is already above the proposed 30 s / 4 GB laptop gate. Root calldata contains an aggregate for two statements. Charging each member half that gas would require a verified inclusion path and a relayer or local aggregation design that handles a second proof without delaying enrollment. This benchmark charges the whole root transaction.
- **Solidity settings on Monad.** Tested Solc 0.8.28, via IR, Cancun, and the same synthetic RSA root at each optimizer setting. The middle profile was the cheapest of the three at runtime despite the larger code allowances on Monad.

| Optimizer runs | Runtime bytes | Deployment gas | Verification gas | Submitted limit | Fee at 100 gwei |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 200 | 55,963 | 12,131,892 | 10,378,878 | 10,897,822 | 1.0898 MON |
| 833 | 59,014 | 12,773,650 | 9,867,941 | 10,361,339 | 1.0361 MON |
| 10,000 | 93,047 | 20,042,411 | 10,294,434 | 10,809,156 | 1.0809 MON |

For the upstream control at 833 runs, Monad used 9,886,528 gas and Ethereum Cancun with a raised code-size limit used 10,032,238 gas. That is a 1.45% reduction for the same control bytecode and fixture. The 98 KB RSA root carries 1.50M calldata gas at the 4/16 byte schedule. Optimizing proof encodings is worth measuring, but outer verification and local recursion dominate the current experiment. All three Monad runs deployed the actual contract and checked that changing the proof causes rejection. The tests used no paid transactions or proving API.

### RSA recursion boundary

The stock R1CS produced a shared-union domain of 2²² and a maximum padded matrix size of 2²¹. The LeanVM guest requires equality and rejected that layout. Reorienting the same constraints gave 2²² for both. The unmodified guest then accepted both proofs, rejected its 17 mutation cases, and produced two direct execution proofs, two lifts, and one grouped root. The root passed four additional native mutation checks. The generated Solidity verifier accepted the same root on local Monad and rejected changed calldata. Overall recursion time includes both statements, and the peak process RSS was 15.4 GB. No verifier checks or security parameters were changed to accommodate the RSA relation.

The circuit measures a fixed RSA public key with a conventional exponent and a full PKCS#1 v1.5 encoding check. It uses one canonical-looking, fixed-size header layout and makes the challenge bytes public. The witness and RSA arithmetic are constrained, and changing either the challenge or signature makes witness generation fail. This experiment does not attest a mailbox, parse DKIM tags or MIME, enforce a provider-key registry, or power the Passport enrollment flow. Keep fresh Gmail import, standards-correct signed header binding, adapter and owner enrollment tests, and a reviewed security profile as separate gates before any rollout.

## Run it

Use Python 3.9 or later on macOS or Linux. The native witness generator needs GMP, nlohmann-json, make, and a C++ compiler. The Solidity measurements use Foundry 1.9.0 with the Monad Anvil network. Temporary clones and generated key or proof files can go outside Passport.

Run from the Passport root.

```sh
bench="$(pwd)/benchmarks/spartan-whir"
scratch="$(mktemp -d)"
git clone https://github.com/ethereum/spartan-whir.git "$scratch/spartan-whir"
git -C "$scratch/spartan-whir" checkout 14d6da4211eda59e65cfd0af5e2dcd89d523edc3
git -C "$scratch/spartan-whir" apply "$bench/upstream-benchmark.patch"
git clone https://github.com/Client-Side-Proving/circom.git "$scratch/circom"
git -C "$scratch/circom" checkout bb7ae6d406debbfe8afc68305cbd6106fda945bc
git clone https://github.com/ethereum/sol-whir-p3.git "$scratch/sol-whir-p3"
git -C "$scratch/sol-whir-p3" checkout b82359ec98e1e3c9f6f39ebf984e7aefb0eeb9be
(cd "$scratch/circom" && cargo +1.96.0 build --release --locked)
(cd "$scratch/spartan-whir" && cargo +1.96.0 build --release --locked \
  --features parallel,poseidon1 --example end_to_end --bin leanvm-full-zk-spark-fixture)
```

```sh
python3 "$bench/workload.py" "$scratch/spartan-whir" "$scratch/circom" \
  "$scratch/rsa-short" --export-spark --align-spark-rows
python3 "$bench/workload.py" "$scratch/spartan-whir" "$scratch/circom" \
  "$scratch/rsa-long" --header-bytes 1024
python3 "$bench/terminal.py" "$scratch/sol-whir-p3"
```

On macOS with Homebrew dependencies in a separate prefix, add `--native-prefix "$(brew --prefix)"` to the workload runs. Use a fresh output directory for each run. The patch authenticates the deserialized verifying key and lets the upstream full-ZK SPARK exporter take the benchmark's Circom relation and witness. `--align-spark-rows` also reorients equivalent R1CS rows for the LeanVM guest. The row pass swaps multiplicands or rewrites a linear equation `0 = C` as `C × 1 = 0`.

To try the recursive export with the short synthetic statements, use the pinned recursive branch and its grouped profile. Use `--proving-timeout-seconds` to bound each proving stage.

```sh
git clone https://github.com/Client-Side-Proving/leanVM.git "$scratch/leanVM"
git -C "$scratch/leanVM" checkout fb0909d0dc3ab4cffd1910c065998effd44a5ee3
lean="$scratch/leanVM"
RUSTUP_TOOLCHAIN=nightly python3 "$lean/script/run_terminal_fixture.py" \
  "$scratch/rsa-short/client-0" "$scratch/rsa-short/client-1" "$scratch/rsa-root" \
  "$lean/crates/spartan_whir_guest/profiles/terminal_grouped.json" --proving-timeout-seconds 90
```

Omit `--align-spark-rows` to reproduce the unaligned SPARK layout. For the control, use the patched Spartan exporter with `--circuit privacy-pools --sample 0` and `--sample 1` as the two client directories. For a fresh root, generate its Solidity verifier before measuring on Monad. The upstream generator imports a Keccak helper from an unpublished research directory. The local `terminal_hashes.py` supplies that codec via PyCryptodome. The upstream verifier embeds the fixed program commitments for its own fixture.

```sh
python3 -m pip install --target "$scratch/python-deps" pycryptodome==3.23.0
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$bench:$scratch/python-deps" \
  python3 "$scratch/sol-whir-p3/script/generate_leanvm_grouped_terminal_fixture.py" \
  "$scratch/rsa-root/native/root-fixture.json" PassportRsa128
python3 "$bench/terminal.py" "$scratch/sol-whir-p3" \
  --fixture PassportRsa128 --network monad
```
