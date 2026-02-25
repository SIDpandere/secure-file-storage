# SecureVault

SecureVault is a Flask-based secure file storage application with AES encryption and Ethereum-backed integrity verification.

## Features
- User authentication (register/login/logout)
- AES encryption for uploaded files
- Blockchain-backed file hash registry (Ganache)
- File tamper detection by hash verification
- Per-user file isolation
- File version history for same-name re-uploads (`v1`, `v2`, ...)
- Security audit timeline and CSV export
- Contract history view for local redeploy scenarios

## Tech Stack
- Python + Flask
- Flask-SQLAlchemy (SQLite)
- Flask-Bcrypt
- PyCryptodome
- Web3.py
- Solidity (`FileRegistry.sol`) + `py-solc-x`

## Project Structure
```text
secure_file_storage/
  app.py
  auth.py
  blockchain.py
  encryption.py
  models.py
  deploy_contract.py
  requirements.txt
  req.txt
  .env.example
  contracts/
    FileRegistry.sol
  templates/
```

## Prerequisites
- Python 3.12 recommended
- Ganache (GUI)

## Setup
1. Clone repository and open project folder.
2. Create virtual environment:
   ```powershell
   py -3.12 -m venv .venv
   ```
3. Install dependencies:
   ```powershell
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
4. Create env file:
   ```powershell
   Copy-Item .env.example .env
   ```
5. Update `.env` values (minimum `FLASK_SECRET`, `GANACHE_URL`).
6. Start Ganache and keep it running.

## Deploy Smart Contract
```powershell
.\.venv\Scripts\python.exe deploy_contract.py
```
Copy printed address into `.env`:
```env
CONTRACT_ADDRESS=0x...
```

## Run Application
```powershell
.\.venv\Scripts\python.exe app.py
```
Open: `http://127.0.0.1:5000`

## How Versioning Works
- Uploading `report.pdf` first time creates version `v1`.
- Uploading `report.pdf` again creates `v2`, then `v3`, etc.
- Each version is stored separately and registered as a separate on-chain record.

## Security Notes
- Passwords are hashed with bcrypt.
- File encryption uses AES.
- Integrity checks compare local encrypted-file hash against on-chain record.
- Use a proper secrets manager for production key handling.

## Troubleshooting
- **Blockchain offline**: ensure Ganache is running on configured URL.
- **Contract call errors**: redeploy contract and update `CONTRACT_ADDRESS`.
- **PowerShell activation blocked**: run Python directly via `.\.venv\Scripts\python.exe`.

## License
MIT
