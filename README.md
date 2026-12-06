# CryptoVault - File Encryption and Decryption System

Protects confidential files using cryptographic encryption.

## Features
- AES-256-GCM authenticated encryption (detects wrong passwords and tampering)
- Password-based keys via scrypt (random salt + nonce for every file)
- Web app (Flask) and command line tool
- Files are processed in memory on the web app and never stored
- Ready to deploy on Render

## Project structure
```
cryptovault/   encryption library
tests/         pytest tests
app.py         Flask web app
cli.py         command line tool
Procfile       process definition
render.yaml    Render deployment config
requirements.txt
```

## Run locally
```bash
pip install -r requirements.txt
python app.py            # http://localhost:5000
```

## CLI
```bash
python cli.py encrypt secret.pdf     # -> secret.pdf.enc
python cli.py decrypt secret.pdf.enc # -> secret.pdf
```

## Tests
```bash
pytest
```

## Deploy
Push to GitHub, then create a new Web Service on Render pointing at the repo. `render.yaml` configures it automatically.

## Security notes
There is no password recovery: if you forget the password, the file cannot be decrypted. Use HTTPS when hosting the web app and choose strong passwords.
