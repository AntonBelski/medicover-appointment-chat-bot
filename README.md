# Medicover Appointment & Chat Monitor Bot

Multi-user Medicover Poland (`online24.medicover.pl`) monitor and interactive Telegram bot (`@MedicoverParserBot`) for:
- Detecting when **"Chat with a doctor" -> Internist** (`telemedicine/api/chats` + `ewt`) opens for each configured user.
- Seeking available **appointment slots** per user with custom region, specialty, clinic, doctor, and date/time filters.
- Adding and managing multiple Medicover accounts directly in Telegram (`/adduser`, `/users`, `/chat`, `/appointments`), with per-user settings and instant Start/Stop controls.
- Handling Medicover OIDC PKCE authentication and interactive 2FA/MFA verification directly through Telegram, storing trusted device tokens in **Fernet-encrypted state** (`data/state.enc`) on an orphan `db-state` branch.

## Security Model
- This repository is **public** to allow unlimited GitHub Actions runtime for private automation.
- **No plaintext secrets, passwords, tokens, SQLite databases, or unredacted logs** are ever committed to `main` or `db-state`.
- Only encrypted `data/state.enc` (encrypted using `STATE_ENCRYPTION_KEY`) is persisted to `origin/db-state`.
- Runtime credentials are passed exclusively via GitHub Actions Secrets (`TELEGRAM_BOT_TOKEN`, `STATE_ENCRYPTION_KEY`, `DEFAULT_USERS_JSON`, optional `TELEGRAM_CHAT_ID` / `ALLOWED_TELEGRAM_CHAT_IDS`).

## Commands
- `/start` or `/menu` — Main interactive dashboard (auto-claims the first caller if `TELEGRAM_CHAT_ID` is unset)
- `/adduser` — Add a Medicover account interactively (or `/adduser <card_number> <password> [label]`, auto-deletes password messages)
- `/users` — Open user list, per-user settings, MFA re-auth, and appointment watches
- `/chat` — Quick Start/Stop toggle for seeking "start a chat with an internist" per user
- `/appointments` — View/create/toggle appointment watches
- `/check` — Trigger an immediate check across all active users
- `/status` — Show daemon status, auth state, and last discovered Medicover channels
- `/cancel` — Cancel an active wizard or MFA prompt

## Local Development
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
pytest -v
python -m medicover_bot.main --once
```
