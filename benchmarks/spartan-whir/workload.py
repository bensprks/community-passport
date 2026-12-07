#!/usr/bin/env python3
"""Measure full-ZK Spartan–WHIR on synthetic RSA-2048 signed headers."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import subprocess
import time


HERE = Path(__file__).resolve().parent
SPARTAN_REVISION = "14d6da4211eda59e65cfd0af5e2dcd89d523edc3"
CIRCOM_REVISION = "bb7ae6d406debbfe8afc68305cbd6106fda945bc"
RSA_EXPONENT = 65_537
LIMBS = 187
BASE = 1 << 11
CARRY_OFFSET = 1 << 19
DER_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")


def revision(path):
    return subprocess.check_output(
        ["git", "-C", path, "rev-parse", "HEAD"], text=True,
    ).strip()


def limbs(value):
    if not 0 <= value < BASE ** LIMBS:
        raise ValueError("value does not fit the RSA limb representation")
    return [(value >> (11 * i)) % BASE for i in range(LIMBS)]


def convolution(left, right):
    coeffs = [0] * (2 * LIMBS - 1)
    for i, a in enumerate(left):
        for j, b in enumerate(right):
            coeffs[i + j] += a * b
    return coeffs


def reduction_witness(left, right, modulus):
    quotient, remainder = divmod(left * right, modulus)
    q, r = limbs(quotient), limbs(remainder)
    lhs = convolution(limbs(left), limbs(right))
    rhs = convolution(limbs(modulus), q)
    carry = 0
    carries = []
    for k, (a, b) in enumerate(zip(lhs, rhs)):
        digit = r[k] if k < LIMBS else 0
        carry, residual = divmod(a - b - digit + carry, BASE)
        if residual or not -CARRY_OFFSET <= carry < CARRY_OFFSET:
            raise ValueError("invalid carry in the synthetic witness")
        carries.append(carry + CARRY_OFFSET)
    if carry:
        raise ValueError("final RSA carry must be zero")
    return q, r, carries[:-1], remainder


def fixture_inputs(fixture, header_bytes, sample):
    case = fixture["cases"][str(header_bytes)][sample]
    header = case["header"].encode("ascii")
    offset, size = fixture["challenge_offset"], fixture["challenge_bytes"]
    modulus = int(fixture["modulus_hex"], 16)
    signature = int(case["signature_hex"], 16)
    prefix = b"\x00\x01" + b"\xff" * (256 - len(DER_SHA256) - 32 - 3) + b"\x00" + DER_SHA256
    encoded = int.from_bytes(prefix + hashlib.sha256(header).digest(), "big")
    if (len(header) != header_bytes or modulus.bit_length() != 2048
            or not 0 < signature < modulus or pow(signature, RSA_EXPONENT, modulus) != encoded):
        raise ValueError("invalid synthetic RSA fixture")
    quotients, remainders, carries = [], [], []
    current = signature
    for i in range(17):
        q, r, c, current = reduction_witness(current, current if i < 16 else signature, modulus)
        quotients.append(q)
        remainders.append(r)
        carries.append(c)
    if current != encoded:
        raise ValueError("witness disagrees with the reference signature verifier")
    inputs = {
        "headerBits": [(byte >> i) & 1 for byte in header for i in range(7, -1, -1)],
        "challenge": list(header[offset:offset + size]),
        "signature": limbs(signature),
        "quotients": quotients,
        "remainders": remainders,
        "carries": carries,
    }
    modulus_limbs = json.dumps(limbs(modulus))
    prefix_limbs = json.dumps(limbs(int.from_bytes(prefix + bytes(32), "big")))
    main = f"component main {{public [challenge]}} = RsaSubject({header_bytes}, {modulus_limbs}, {prefix_limbs}, {offset}, {size});"
    return inputs, main


def measure(phase, command, directory, *, reject=False):
    log = directory / f"{phase}.log"
    started = time.monotonic()
    with log.open("wb") as sink, subprocess.Popen(
        command, cwd=directory, stdout=sink, stderr=sink,
    ) as child:
        _, status, usage = os.wait4(child.pid, 0)
        child.returncode = os.waitstatus_to_exitcode(status)
    elapsed = time.monotonic() - started
    if reject:
        output = log.read_text(errors="replace")
        if child.returncode == 0 or not re.search(r"assert", output, re.IGNORECASE):
            raise RuntimeError(f"expected a circuit assertion failure; see {log}")
    elif child.returncode != 0:
        raise RuntimeError(f"{phase} failed with status {child.returncode}; see {log}")
    # macOS reports bytes and Linux reports KiB.
    rss_bytes = usage.ru_maxrss * (1 if platform.system() == "Darwin" else 1024)
    return {"seconds": round(elapsed, 3), "peak_rss_bytes": rss_bytes}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("spartan_repo", type=Path)
    parser.add_argument("circom_repo", type=Path)
    parser.add_argument("output", type=Path, help="new directory for generated artifacts")
    parser.add_argument("--header-bytes", type=int, choices=[128, 1024], default=128)
    parser.add_argument("--native-prefix", type=Path, help="prefix containing GMP and nlohmann/json.hpp")
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--export-spark", action="store_true", help="also export both statements for LeanVM")
    parser.add_argument("--align-spark-rows", action="store_true", help="orient equivalent R1CS rows for LeanVM")
    args = parser.parse_args()
    if args.align_spark_rows and not args.export_spark:
        parser.error("--align-spark-rows requires --export-spark")
    if args.threads < 1 or args.repetitions < 1:
        parser.error("threads and repetitions must be positive")
    spartan = args.spartan_repo.resolve()
    circom = args.circom_repo.resolve()
    if revision(spartan) != SPARTAN_REVISION or revision(circom) != CIRCOM_REVISION:
        parser.error(f"expected spartan-whir {SPARTAN_REVISION} and circom {CIRCOM_REVISION}")
    runner = spartan / "target" / "release" / "examples" / "end_to_end"
    compiler = circom / "target" / "release" / "circom"
    if not runner.is_file() or not compiler.is_file():
        parser.error("build the pinned prover and Circom in release mode first")
    os.environ["RAYON_NUM_THREADS"] = str(args.threads)
    directory = args.output.resolve()
    directory.mkdir(parents=True)
    fixture_bytes = (HERE / "rsa-fixture.json").read_bytes()
    fixture = json.loads(fixture_bytes)
    inputs, main_declaration = fixture_inputs(fixture, args.header_bytes, 0)
    circuit = directory / "bench.circom"
    circuit.write_text((HERE / "rsa_subject.circom").read_text() + "\n" + main_declaration + "\n")
    (directory / "input.json").write_text(json.dumps(inputs))
    invalid = {**inputs, "challenge": [inputs["challenge"][0] ^ 1, *inputs["challenge"][1:]]}
    (directory / "invalid-challenge.json").write_text(json.dumps(invalid))
    invalid_signature = {**inputs, "signature": [inputs["signature"][0] ^ 1, *inputs["signature"][1:]]}
    (directory / "invalid-signature.json").write_text(json.dumps(invalid_signature))
    compile_metrics = measure("compile", [
        compiler, circuit, "--prime", "koalabear", "--r1cs", "--c",
        "-l", spartan / "tests/circuits/koalabear-sha256-optimized",
    ], directory)
    make = ["make", "-C", "bench_cpp", "-j", str(args.threads)]
    if args.native_prefix is not None:
        prefix = args.native_prefix.resolve()
        make += [
            f"CC=c++ -L{shlex.quote(str(prefix / 'lib'))}",
            f"CFLAGS=-std=c++11 -O3 -I. -I{shlex.quote(str(prefix / 'include'))}",
        ]
    build_metrics = measure("build-witness", make, directory)
    generator = [directory / "bench_cpp" / "bench"]
    witness_metrics = measure("witness", [*generator, "input.json", "bench.wtns"], directory)
    for case in ("invalid-challenge", "invalid-signature"):
        measure(case, [*generator, f"{case}.json", f"{case}.wtns"], directory, reject=True)
    setup = measure("setup", [runner, "setup", "bench.r1cs", "proving-key.bin", "verifying-key.bin"], directory)
    proving, verification = [], []
    for i in range(args.repetitions):
        proof = f"proof-{i + 1}.bin"
        statement = f"statement-{i + 1}.bin"
        proving.append(measure(
            f"prove-{i + 1}", [runner, "prove", "proving-key.bin", "bench.wtns", proof, statement], directory,
        ))
        verification.append(measure(
            f"verify-{i + 1}", [runner, "verify", "verifying-key.bin", statement, proof], directory,
        ))
    counts = {
        label: int(count) for label, count in re.findall(
            r"^(non-linear constraints|linear constraints|wires):\s*(\d+)",
            (directory / "compile.log").read_text(), flags=re.MULTILINE,
        )
    }
    summary = {
        "scope": "Synthetic fixed-key RSA-2048/SHA-256 header, Spartan-WHIR DirectSparse only",
        "host": f"{platform.system()} {platform.machine()}",
        "spartan_revision": SPARTAN_REVISION,
        "circom_revision": CIRCOM_REVISION,
        "rayon_threads": args.threads,
        "signed_header_bytes": args.header_bytes,
        "fixture_sha256": hashlib.sha256(fixture_bytes).hexdigest(),
        **counts,
        "compile": compile_metrics,
        "build_witness": build_metrics,
        "witness": witness_metrics,
        "setup": setup,
        "prove": proving,
        "native_verify": verification,
        "inner_proof_bytes": [(directory / f"proof-{i + 1}.bin").stat().st_size for i in range(args.repetitions)],
        "proving_key_bytes": (directory / "proving-key.bin").stat().st_size,
        "invalid_challenge_rejected": True,
        "invalid_signature_rejected": True,
    }
    (directory / "result.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2), flush=True)
    if args.export_spark:
        exporter = spartan / "target" / "release" / "leanvm-full-zk-spark-fixture"
        second_inputs, _ = fixture_inputs(fixture, args.header_bytes, 1)
        (directory / "input-2.json").write_text(json.dumps(second_inputs))
        measure("witness-2", [*generator, "input-2.json", "bench-2.wtns"], directory)
        os.environ["SPARK_FRESH_MASK_BATCHING"] = "same_height"
        os.environ["SPARK_MASK_PACKING"] = "all_free_basis"
        spark = {"aligned_rows": args.align_spark_rows}
        for sample, witness in enumerate(("bench.wtns", "bench-2.wtns")):
            spark[f"client-{sample}"] = measure(f"spark-{sample}", [
                exporter, f"client-{sample}", "--circuit", "passport-rsa", "--r1cs",
                "bench.r1cs", "--witness", witness, "--sample", str(sample),
                *(["--align-rows"] if args.align_spark_rows else []),
            ], directory)
        (directory / "spark-result.json").write_text(json.dumps(spark, indent=2) + "\n")



if __name__ == "__main__":
    main()
