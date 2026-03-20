# SecureChat — Encrypted P2P Messenger (MVP)

A browser-based, end-to-end encrypted messenger with PIN-authenticated handshake and intrusion detection.

## ✅ Features

- **New Session / Join Session** flow
- **6-digit PIN** with box-style input
- **10-minute handshake timer** (for PIN exchange)
- **3-hour chat session timer** (resets on activity)
- **Password protection** (min 8 characters, HTML form)
- **AES-GCM** for public key protection (using PIN)
- **OpenPGP (GPG)** for message encryption
- **Hash chaining** based on previous full plaintext
- **Intrusion detection** on hash mismatch
- **Isolated 1:1 sessions** (UUID per pair)
- **Accurate message sequencing** (no duplicates, ordered)
- **Restart-safe log analyzer** (`ts.json` persistence)
- **Multi-user support**
- **Static frontend** (HTML + JS)
- **Log-based transport** (query strings)
- **Apache & Nginx support**

## 🚀 Deployment

1. Clone repo
2. Copy `frontend/*` to web root (`/var/www/html/`)
3. Create dirs:
   ```bash
   mkdir -p /var/www/html/handshake /var/www/html/sessions
   chmod 755 /var/www/html/handshake /var/www/html/sessions
   ```
4. Configure Nginx/Apache with provided configs (enable HTTPS)
5. Copy `backend/config.yaml.example` → `config.yaml` and edit
6. Run analyzer:
   ```bash
   cd backend
   pip install paramiko pyyaml
   python log_analyzer.py
   ```

> 🔐 All encryption happens in-browser. No data stored on servers.
