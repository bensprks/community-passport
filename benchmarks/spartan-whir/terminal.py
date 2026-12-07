#!/usr/bin/env python3
"""Replay the pinned upstream LeanVM proof on disposable local Anvil nodes."""

import argparse
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import re
import socket
import subprocess
import time
from urllib.error import URLError
from urllib.request import Request, urlopen


REVISION = "b82359ec98e1e3c9f6f39ebf984e7aefb0eeb9be"
FIXTURE = "GroupedLogupKeccakPow28T6"
CALLDATA_SHA256 = "4b19f1f09184bd014167f9a418a868a8c0f07e757785a63d38fde61ee5b61092"
MONAD_TX_CAP = 30_000_000


def output(*args, cwd=None):
    return subprocess.check_output(args, text=True, cwd=cwd).strip()


class RpcError(RuntimeError):
    pass


def rpc(url, method, *params):
    request = Request(url, json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": method, "params": params,
    }).encode(), {"Content-Type": "application/json"})
    with urlopen(request, timeout=30) as response:
        body = json.load(response)
    if "error" in body:
        raise RpcError(f"{method}: {body['error']}")
    return body["result"]


@contextmanager
def local_chain(network):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    command = ["anvil", "--network", network, "--silent", "--port", str(port)]
    if network == "monad":
        command += ["--enable-tx-gas-limit"]
    else:
        # Baseline for the original fixture, whose contract exceeds EIP-170.
        command += ["--hardfork", "cancun", "--code-size-limit", "65536"]
    process = subprocess.Popen(command, stdout=subprocess.DEVNULL)
    try:
        url = f"http://127.0.0.1:{port}"
        for _ in range(100):
            if process.poll() is not None:
                raise RuntimeError(f"Anvil ({network}) exited during startup")
            try:
                accounts = rpc(url, "eth_accounts")
                break
            except (URLError, OSError):
                time.sleep(0.05)
        else:
            raise RuntimeError(f"Anvil ({network}) did not start")
        yield url, accounts[0]
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def transaction(url, sender, data, to=None):
    call = {"from": sender, "data": "0x" + data.hex()}
    if to is not None:
        call["to"] = to
    estimate = int(rpc(url, "eth_estimateGas", call), 16)
    limit = (estimate * 105 + 99) // 100
    if limit > MONAD_TX_CAP:
        raise RuntimeError(f"gas limit with 5% headroom exceeds {MONAD_TX_CAP:,}: {limit:,}")
    before = int(rpc(url, "eth_getBalance", sender, "latest"), 16)
    tx_hash = rpc(url, "eth_sendTransaction", {**call, "gas": hex(limit)})
    for _ in range(100):
        receipt = rpc(url, "eth_getTransactionReceipt", tx_hash)
        if receipt is not None:
            break
        time.sleep(0.05)
    else:
        raise RuntimeError(f"no receipt for {tx_hash}")
    if receipt["status"] != "0x1":
        raise RuntimeError(f"transaction reverted: {tx_hash}; gas used {receipt['gasUsed']}")
    after = int(rpc(url, "eth_getBalance", sender, "latest"), 16)
    return receipt["contractAddress"], {
        "gas_estimate": estimate,
        "gas_limit": limit,
        "gas_used": int(receipt["gasUsed"], 16),
        "effective_gas_price_wei": int(receipt["effectiveGasPrice"], 16),
        "sender_balance_delta_wei": before - after,
        "cost_at_100_gwei_mon_if_charged_limit": limit / 10_000_000,
    }


def run(network, initcode, runtime, calldata):
    with local_chain(network) as (url, sender):
        address, deploy = transaction(url, sender, initcode)
        if rpc(url, "eth_getCode", address, "latest") != "0x" + runtime.hex():
            raise RuntimeError("deployed verifier bytecode differs from the build artifact")
        call = {"from": sender, "to": address, "data": "0x" + calldata.hex()}
        expected = "0x" + (1).to_bytes(32, "big").hex()
        if rpc(url, "eth_call", call, "latest") != expected:
            raise RuntimeError("published proof was not accepted")
        changed = bytearray(calldata)
        # Change a byte in the interior, away from trailing ABI padding.
        changed[len(changed) // 2] ^= 1
        try:
            result = rpc(url, "eth_call", {**call, "data": "0x" + changed.hex()}, "latest")
        except RpcError as error:
            if "revert" not in str(error).lower():
                raise
        else:
            if result == expected:
                raise RuntimeError("changed proof was accepted")
        _, verify = transaction(url, sender, calldata, address)
        return {"network": network, "deployment": deploy, "verification": verify,
                "changed_proof_rejected": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("verifier_repo", type=Path)
    parser.add_argument("--fixture", default=FIXTURE, help="grouped terminal fixture label")
    parser.add_argument("--optimizer-runs", type=int, default=833)
    parser.add_argument("--network", choices=["monad", "ethereum", "both"], default="both")
    args = parser.parse_args()
    repo = args.verifier_repo.resolve()
    if output("git", "rev-parse", "HEAD", cwd=repo) != REVISION:
        raise SystemExit(f"Expected sol-whir-p3 at {REVISION}")
    subprocess.run(["git", "diff", "--quiet", "HEAD", "--", "src"], cwd=repo, check=True)
    if not re.fullmatch(r"[A-Za-z0-9_]+", args.fixture):
        parser.error("fixture label must contain only letters, digits, and underscores")
    fixture = repo / "testdata" / "leanvm_terminal" / args.fixture
    manifest = json.loads((fixture / "manifest.json").read_text())
    contract = manifest["contract"]
    if not re.fullmatch(r"LeanVmGroupedTerminal_[A-Za-z0-9_]+", contract) or (
        manifest["entry_point"] != "verifyGroupedLogupV1"
    ):
        raise SystemExit("Expected the grouped terminal verifier manifest")
    calldata = (fixture / "calldata.bin").read_bytes()
    digest = hashlib.sha256(calldata).hexdigest()
    if digest != manifest["calldata_sha256"] or (
        args.fixture == FIXTURE and digest != CALLDATA_SHA256
    ):
        raise SystemExit("Fixture calldata has changed")
    subprocess.run([
        "forge", "build", "--evm-version", "cancun", "--optimizer-runs", str(args.optimizer_runs),
        f"src/leanvm/generated/{contract}.sol",
    ], cwd=repo, stdout=subprocess.DEVNULL, check=True)
    artifact = json.loads((repo / "out" / f"{contract}.sol" / f"{contract}.json").read_text())
    metadata = artifact["metadata"]
    initcode = bytes.fromhex(artifact["bytecode"]["object"].removeprefix("0x"))
    runtime = bytes.fromhex(artifact["deployedBytecode"]["object"].removeprefix("0x"))
    networks = ["monad", "ethereum"] if args.network == "both" else [args.network]
    print(json.dumps({
        "scope": "LeanVM recursive fixture, without Passport enrollment",
        "fixture": args.fixture,
        "anvil": output("anvil", "--version"),
        "verifier_revision": REVISION,
        "calldata_sha256": digest,
        "root_profile": manifest["root_profile"],
        "full_composition_security_established": manifest["full_composition_security_established"],
        "compiler": metadata["compiler"]["version"],
        "compiler_evm_version": metadata["settings"]["evmVersion"],
        "optimizer_runs": metadata["settings"]["optimizer"]["runs"],
        "runtime_bytes": len(runtime),
        "initcode_bytes": len(initcode),
        "calldata_bytes": len(calldata),
        "calldata_zero_bytes": calldata.count(0),
        "calldata_gas_at_4_16": 16 * len(calldata) - 12 * calldata.count(0),
        "results": [run(network, initcode, runtime, calldata) for network in networks],
    }, indent=2))


if __name__ == "__main__":
    main()
