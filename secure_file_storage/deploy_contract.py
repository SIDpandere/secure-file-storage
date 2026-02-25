"""
deploy_contract.py
Deploy FileRegistry.sol to any EVM RPC endpoint.
Uses private-key signing when DEPLOYER_PRIVATE_KEY is set,
otherwise falls back to unlocked node account (Ganache mode).
"""

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv
from solcx import compile_standard, install_solc
from web3 import Web3

load_dotenv()

WEB3_PROVIDER_URL = os.getenv("WEB3_PROVIDER_URL") or os.getenv("GANACHE_URL", "http://127.0.0.1:7545")
DEPLOYER_PRIVATE_KEY = os.getenv("DEPLOYER_PRIVATE_KEY", "").strip()
CONTRACT_SOL = os.path.join("contracts", "FileRegistry.sol")
ABI_OUTPUT = "contract_abi.json"
ADDRESS_OUTPUT = ".contract_address"
HISTORY_OUTPUT = ".contract_history.json"
SOLC_VERSION = "0.8.20"
EVM_VERSION = "paris"
ENV_FILE = ".env"


def build_fee_fields(w3: Web3) -> dict:
    latest = w3.eth.get_block("latest")
    if latest.get("baseFeePerGas") is not None:
        priority = w3.to_wei(2, "gwei")
        max_fee = int(latest["baseFeePerGas"] * 2 + priority)
        return {"maxFeePerGas": max_fee, "maxPriorityFeePerGas": priority}
    return {"gasPrice": w3.eth.gas_price}


def write_contract_address_to_env(contract_address: str, env_path: str = ENV_FILE) -> None:
    path = Path(env_path)
    if not path.exists():
        return

    lines = path.read_text(encoding="utf-8").splitlines()
    updated = []
    replaced = False
    for line in lines:
        if line.startswith("CONTRACT_ADDRESS="):
            updated.append(f"CONTRACT_ADDRESS={contract_address}")
            replaced = True
        else:
            updated.append(line)

    if not replaced:
        updated.append(f"CONTRACT_ADDRESS={contract_address}")

    path.write_text("\n".join(updated) + "\n", encoding="utf-8")


def append_contract_history(
    contract_address: str,
    provider_url: str,
    chain_id: int,
    tx_hash: str,
    history_path: str = HISTORY_OUTPUT,
) -> None:
    path = Path(history_path)
    history = []
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                history = loaded
        except Exception:
            history = []

    key = (contract_address.lower(), str(chain_id), provider_url)
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    filtered = []
    for item in history:
        if not isinstance(item, dict):
            continue
        item_key = (
            str(item.get("address", "")).lower(),
            str(item.get("chain_id", "")),
            str(item.get("provider_url", "")),
        )
        if item_key == key:
            continue
        filtered.append(item)

    entry = {
        "address": contract_address,
        "chain_id": chain_id,
        "provider_url": provider_url,
        "tx_hash": tx_hash,
        "deployed_at": now_utc,
    }
    filtered.insert(0, entry)
    path.write_text(json.dumps(filtered, indent=2), encoding="utf-8")


def deploy_contract(
    provider_url: str | None = None,
    private_key: str | None = None,
    persist_env: bool = False,
) -> dict:
    provider_url = provider_url or WEB3_PROVIDER_URL
    private_key = DEPLOYER_PRIVATE_KEY if private_key is None else private_key

    print(f"[deploy] Connecting to provider at {provider_url} ...")
    w3 = Web3(Web3.HTTPProvider(provider_url))
    if not w3.is_connected():
        raise RuntimeError("Cannot connect to provider URL.")

    chain_id = w3.eth.chain_id
    print(f"[deploy] Connected. Chain ID: {chain_id}")

    if private_key:
        deployer_address = w3.eth.account.from_key(private_key).address
        print(f"[deploy] Deploying with private-key signer: {deployer_address}")
    else:
        if not w3.eth.accounts:
            raise RuntimeError("No unlocked accounts available. Set DEPLOYER_PRIVATE_KEY in .env.")
        deployer_address = w3.eth.accounts[0]
        print(f"[deploy] Deploying with unlocked account: {deployer_address}")

    print(f"[deploy] Installing solc {SOLC_VERSION} ...")
    install_solc(SOLC_VERSION)

    with open(CONTRACT_SOL, "r", encoding="utf-8") as f:
        source = f.read()

    print("[deploy] Compiling FileRegistry.sol ...")
    compiled = compile_standard(
        {
            "language": "Solidity",
            "sources": {"FileRegistry.sol": {"content": source}},
            "settings": {
                "evmVersion": EVM_VERSION,
                "outputSelection": {
                    "*": {"*": ["abi", "metadata", "evm.bytecode", "evm.sourceMap"]}
                },
            },
        },
        solc_version=SOLC_VERSION,
    )

    abi = compiled["contracts"]["FileRegistry.sol"]["FileRegistry"]["abi"]
    bytecode = compiled["contracts"]["FileRegistry.sol"]["FileRegistry"]["evm"]["bytecode"]["object"]

    with open(ABI_OUTPUT, "w", encoding="utf-8") as f:
        json.dump(abi, f, indent=2)
    print(f"[deploy] ABI saved to {ABI_OUTPUT}")

    contract = w3.eth.contract(abi=abi, bytecode=bytecode)

    if private_key:
        nonce = w3.eth.get_transaction_count(deployer_address)
        tx = contract.constructor().build_transaction(
            {
                "from": deployer_address,
                "chainId": chain_id,
                "nonce": nonce,
                "gas": 3_000_000,
                **build_fee_fields(w3),
            }
        )
        signed = w3.eth.account.sign_transaction(tx, private_key=private_key)
        raw_tx = getattr(signed, "rawTransaction", None) or getattr(signed, "raw_transaction")
        tx_hash = w3.eth.send_raw_transaction(raw_tx)
    else:
        tx_hash = contract.constructor().transact({"from": deployer_address, "gas": 3_000_000})

    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    tx_hash_hex = tx_hash.hex()
    contract_address = receipt.contractAddress

    print(f"[deploy] Contract deployed at: {contract_address}")
    print(f"[deploy]    TX hash: {tx_hash_hex}")
    print(f"[deploy]    Gas used: {receipt.gasUsed}")

    with open(ADDRESS_OUTPUT, "w", encoding="utf-8") as f:
        f.write(contract_address)

    append_contract_history(
        contract_address=contract_address,
        provider_url=provider_url,
        chain_id=chain_id,
        tx_hash=tx_hash_hex,
    )

    if persist_env:
        write_contract_address_to_env(contract_address)

    return {
        "contract_address": contract_address,
        "tx_hash": tx_hash_hex,
        "gas_used": receipt.gasUsed,
        "block_number": receipt.blockNumber,
        "chain_id": chain_id,
    }


def main():
    try:
        result = deploy_contract(persist_env=False)
    except Exception as exc:
        print(f"[deploy] ERROR: {exc}")
        sys.exit(1)

    print("\n[deploy] Add this to your .env file:")
    print(f"    CONTRACT_ADDRESS={result['contract_address']}")


if __name__ == "__main__":
    main()
