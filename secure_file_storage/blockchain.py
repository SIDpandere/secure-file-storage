"""
blockchain.py
Web3.py interface to FileRegistry smart contract.
Supports local Ganache unlocked accounts and private-key signing mode.
Automatically redeploys contract on local dev chains when address is missing/stale.
"""

import json
import os
from datetime import datetime

from dotenv import load_dotenv
from web3 import Web3
from web3.exceptions import BadFunctionCallOutput, ContractLogicError, TransactionNotFound

from deploy_contract import deploy_contract, write_contract_address_to_env

load_dotenv()

WEB3_PROVIDER_URL = os.getenv("WEB3_PROVIDER_URL") or os.getenv("GANACHE_URL", "http://127.0.0.1:7545")
CONTRACT_ADDRESS = os.getenv("CONTRACT_ADDRESS", "")
DEPLOYER_PRIVATE_KEY = os.getenv("DEPLOYER_PRIVATE_KEY", "").strip()
AUTO_DEPLOY_CONTRACT = os.getenv("AUTO_DEPLOY_CONTRACT", "true").strip().lower() in {"1", "true", "yes", "on"}
ABI_FILE = "contract_abi.json"
ADDR_FILE = ".contract_address"
HISTORY_FILE = ".contract_history.json"


class BlockchainManager:
    """Wraps Web3 + FileRegistry contract interactions."""

    def __init__(self):
        self.w3 = Web3(Web3.HTTPProvider(WEB3_PROVIDER_URL))
        self.contract = None
        self.signer = None
        self.contract_address = ""
        self._connect()

    def _ensure_ready(self):
        """Best-effort reconnect so status does not stay stale."""
        if self.is_ready:
            return
        self._connect()

    def _is_local_chain(self) -> bool:
        try:
            chain_id = self.w3.eth.chain_id
            return chain_id in {1337, 5777, 31337}
        except Exception:
            return False

    def _load_address_from_file(self) -> str:
        if not os.path.exists(ADDR_FILE):
            return ""
        try:
            with open(ADDR_FILE, "r", encoding="utf-8") as f:
                return f.read().strip()
        except Exception:
            return ""

    def _load_abi(self):
        with open(ABI_FILE, "r", encoding="utf-8") as f:
            return json.load(f)

    def _has_code(self, address: str) -> bool:
        if not address:
            return False
        try:
            code = self.w3.eth.get_code(Web3.to_checksum_address(address))
            return len(code) > 0
        except Exception:
            return False

    def _resolve_signer(self):
        if DEPLOYER_PRIVATE_KEY:
            return self.w3.eth.account.from_key(DEPLOYER_PRIVATE_KEY)
        if self.w3.eth.accounts:
            return type("Signer", (), {"address": self.w3.eth.accounts[0]})()
        return None

    def _maybe_auto_deploy(self) -> str:
        if not AUTO_DEPLOY_CONTRACT or not self._is_local_chain():
            return ""

        print("[blockchain] INFO: Contract missing/stale on local chain. Auto-deploying...")
        result = deploy_contract(
            provider_url=WEB3_PROVIDER_URL,
            private_key=DEPLOYER_PRIVATE_KEY or None,
            persist_env=True,
        )
        address = result["contract_address"]
        os.environ["CONTRACT_ADDRESS"] = address
        return address

    def _connect(self):
        if not self.w3.is_connected():
            self.contract = None
            self.signer = None
            print(f"[blockchain] WARNING: Cannot connect to provider at {WEB3_PROVIDER_URL}")
            return

        self.signer = self._resolve_signer()
        if not self.signer:
            self.contract = None
            print("[blockchain] WARNING: No signer available. Set DEPLOYER_PRIVATE_KEY or run Ganache with unlocked accounts.")
            return

        # Prefer already resolved address first, then env constant, then file
        candidate = self.contract_address or CONTRACT_ADDRESS.strip()

        if not candidate:
            file_addr = self._load_address_from_file()
            if file_addr:
                candidate = file_addr
                os.environ["CONTRACT_ADDRESS"] = file_addr
                write_contract_address_to_env(file_addr)

        if candidate and not self._has_code(candidate):
            print(f"[blockchain] WARNING: No contract code at {candidate}. Address is stale for this chain.")
            candidate = ""

        if not candidate:
            candidate = self._maybe_auto_deploy()

        if not candidate:
            self.contract = None
            self.contract_address = ""
            print("[blockchain] WARNING: CONTRACT_ADDRESS not set/valid. Run deploy_contract.py.")
            return

        try:
            abi = self._load_abi()
            self.contract = self.w3.eth.contract(
                address=Web3.to_checksum_address(candidate),
                abi=abi,
            )
            self.contract_address = candidate
            print(
                f"[blockchain] Connected to chain {self.w3.eth.chain_id} with signer {self.signer.address} "
                f"and contract {self.contract_address}"
            )
        except Exception as exc:
            self.contract = None
            print(f"[blockchain] ERROR loading contract: {exc}")

    @property
    def is_ready(self) -> bool:
        return self.contract is not None and self.signer is not None and self.w3.is_connected()

    def _build_fee_fields(self) -> dict:
        latest = self.w3.eth.get_block("latest")
        if latest.get("baseFeePerGas") is not None:
            priority = self.w3.to_wei(2, "gwei")
            max_fee = int(latest["baseFeePerGas"] * 2 + priority)
            return {"maxFeePerGas": max_fee, "maxPriorityFeePerGas": priority}
        return {"gasPrice": self.w3.eth.gas_price}

    def _read_record_from_contract(self, contract, index: int) -> dict | None:
        try:
            r = contract.functions.getRecord(index).call()
            chain_name = r[2]
            base_name = chain_name
            version = None
            if "::v" in chain_name:
                maybe_base, maybe_ver = chain_name.rsplit("::v", 1)
                if maybe_ver.isdigit():
                    base_name = maybe_base
                    version = int(maybe_ver)
            return {
                "index": r[0],
                "timestamp": r[1],
                "file_name": chain_name,
                "display_file_name": base_name,
                "version": version,
                "file_hash": r[3],
                "uploader": r[4],
                "uploader_user": r[5],
                "datetime": datetime.utcfromtimestamp(r[1]).strftime("%Y-%m-%d %H:%M:%S UTC"),
            }
        except (ContractLogicError, BadFunctionCallOutput, Exception):
            return None

    def register_file(self, file_name: str, file_hash: str, uploader_user: str, wallet_address: str | None = None) -> dict:
        self._ensure_ready()
        if not self.is_ready:
            raise RuntimeError("Blockchain not connected. Check provider URL, contract address, and signer settings.")

        sender = self.signer.address

        if DEPLOYER_PRIVATE_KEY:
            nonce = self.w3.eth.get_transaction_count(sender)
            tx = self.contract.functions.registerFile(file_name, file_hash, uploader_user).build_transaction(
                {
                    "from": sender,
                    "chainId": self.w3.eth.chain_id,
                    "nonce": nonce,
                    "gas": 500_000,
                    **self._build_fee_fields(),
                }
            )
            signed = self.w3.eth.account.sign_transaction(tx, private_key=DEPLOYER_PRIVATE_KEY)
            raw_tx = getattr(signed, "rawTransaction", None) or getattr(signed, "raw_transaction")
            tx_hash = self.w3.eth.send_raw_transaction(raw_tx)
        else:
            tx_hash = self.contract.functions.registerFile(file_name, file_hash, uploader_user).transact(
                {"from": sender, "gas": 500_000}
            )

        receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash)
        logs = self.contract.events.FileRegistered().process_receipt(receipt)
        record_index = logs[0]["args"]["index"] if logs else None

        return {
            "tx_hash": tx_hash.hex(),
            "block_number": receipt.blockNumber,
            "record_index": record_index,
            "gas_used": receipt.gasUsed,
            "sender": sender,
            "linked_wallet": wallet_address,
        }

    def get_record(self, index: int) -> dict | None:
        self._ensure_ready()
        if not self.is_ready:
            return None
        return self._read_record_from_contract(self.contract, index)

    def get_all_records(self) -> list[dict]:
        self._ensure_ready()
        if not self.is_ready:
            return []
        try:
            count = self.contract.functions.getRecordCount().call()
        except Exception:
            return []

        records = []
        for i in range(count):
            rec = self._read_record_from_contract(self.contract, i)
            if rec:
                records.append(rec)
        return records

    def get_all_records_for_address(self, address: str) -> list[dict]:
        self._ensure_ready()
        if not self.w3.is_connected() or not address:
            return []
        if not self._has_code(address):
            return []

        try:
            abi = self._load_abi()
            contract = self.w3.eth.contract(address=Web3.to_checksum_address(address), abi=abi)
            count = contract.functions.getRecordCount().call()
        except Exception:
            return []

        records = []
        for i in range(count):
            rec = self._read_record_from_contract(contract, i)
            if rec:
                records.append(rec)
        return records

    def get_contract_history(self) -> list[dict]:
        self._ensure_ready()
        history = []
        if os.path.exists(HISTORY_FILE):
            try:
                with open(HISTORY_FILE, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, list):
                    history = [x for x in loaded if isinstance(x, dict)]
            except Exception:
                history = []

        if self.contract_address:
            exists = any(str(x.get("address", "")).lower() == self.contract_address.lower() for x in history)
            if not exists:
                try:
                    chain_id = self.w3.eth.chain_id if self.w3.is_connected() else None
                except Exception:
                    chain_id = None
                history.insert(0, {
                    "address": self.contract_address,
                    "chain_id": chain_id,
                    "provider_url": WEB3_PROVIDER_URL,
                    "tx_hash": "",
                    "deployed_at": "",
                })

        seen = set()
        unique = []
        for item in history:
            addr = str(item.get("address", "")).strip()
            if not addr:
                continue
            key = addr.lower()
            if key in seen:
                continue
            seen.add(key)
            unique.append(item)
        return unique

    def find_record_by_filename(self, file_name: str, uploader_user: str | None = None) -> dict | None:
        if not self.is_ready:
            return None
        records = self.get_all_records()
        matches = [
            r for r in records
            if r["file_name"] == file_name and (uploader_user is None or r["uploader_user"] == uploader_user)
        ]
        return matches[-1] if matches else None

    def verify_file(self, index: int, file_hash: str) -> bool:
        self._ensure_ready()
        if not self.is_ready:
            return False
        try:
            return self.contract.functions.verifyFile(index, file_hash).call()
        except Exception:
            return False

    def get_network_info(self) -> dict:
        self._ensure_ready()
        if not self.w3.is_connected():
            return {"connected": False}

        signer_address = self.signer.address if self.signer else None
        try:
            balance_wei = self.w3.eth.get_balance(signer_address) if signer_address else 0
            balance_eth = self.w3.from_wei(balance_wei, "ether") if signer_address else 0
        except Exception:
            balance_eth = 0

        return {
            "connected": True,
            "chain_id": self.w3.eth.chain_id,
            "block_number": self.w3.eth.block_number,
            "accounts": self.w3.eth.accounts[:5] if self.w3.eth.accounts else ([signer_address] if signer_address else []),
            "contract_address": self.contract_address,
            "ganache_url": WEB3_PROVIDER_URL,
            "provider_url": WEB3_PROVIDER_URL,
            "signer": signer_address,
            "signer_balance_eth": str(balance_eth),
            "auto_deploy_contract": AUTO_DEPLOY_CONTRACT,
        }

    def get_tx_status_map(self, tx_hashes: list[str]) -> dict:
        """
        Return tx status for a list of hashes.
        states: success | failed | pending | unknown
        """
        self._ensure_ready()
        if not self.w3.is_connected():
            return {}

        statuses = {}
        for txh in [h for h in tx_hashes if h]:
            if txh in statuses:
                continue
            try:
                receipt = self.w3.eth.get_transaction_receipt(txh)
                statuses[txh] = {
                    "state": "success" if receipt.status == 1 else "failed",
                    "block_number": receipt.blockNumber,
                }
            except TransactionNotFound:
                statuses[txh] = {"state": "pending", "block_number": None}
            except Exception:
                statuses[txh] = {"state": "unknown", "block_number": None}
        return statuses

    def get_ganache_info(self) -> dict:
        return self.get_network_info()
