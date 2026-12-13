# 🧬 Linux Symbiont

**A lightweight, owner-controlled Host Intrusion Detection System (HIDS) and Self-Healing Watchdog for Linux.**

Inspired by biological symbiosis: an organism that lives in harmony with its host and actively protects it through survival instinct — **zero propagation, zero stealth against the owner, 100% transparent and auditable**.

---

## 🛡️ Four Defensive Organs

1. **Self-Healing Watchdog:** Monitors critical `systemd` services (e.g. `sshd`, `firewalld`, `tailscaled`) and automatically restarts them if they crash, with anti-loop rate limiting (`max_heals_per_hour`).
2. **File Integrity Monitoring (FIM):** Computes and compares **SHA-256** digests of critical system files (`/etc/passwd`, `/etc/sudoers`, SSH configs, boot images) to detect unauthorized modifications.
3. **Network Port Sentinel:** Tracks non-loopback TCP listening sockets via `ss` and alerts immediately when an unexpected port opens.
4. **Thermal Reflex:** Reads Linux `/sys/class/thermal` zones and alerts on overheating with configurable cooldown to prevent alert fatigue.

---

## 🚀 Quick Start (Arch / Debian / Ubuntu / Fedora)

```bash
# 1. Install script and config
sudo install -m 755 symbiont.py /usr/local/bin/symbiont.py
sudo install -d -m 700 /etc/linux-symbiont /var/lib/linux-symbiont
sudo install -m 600 config.example.json /etc/linux-symbiont/config.json

# 2. (Optional) Configure Telegram alerts via environment file (never hardcoded)
cat <<'EOF' | sudo tee /etc/linux-symbiont/alerts.env >/dev/null
SYMBIONT_TELEGRAM_TOKEN=your_bot_token_here
SYMBIONT_TELEGRAM_CHAT_ID=your_chat_id_here
EOF
sudo chmod 600 /etc/linux-symbiont/alerts.env

# 3. Initialize clean baseline (FIM hashes + listening ports)
sudo /usr/local/bin/symbiont.py --init

# 4. Install and enable systemd 2-minute pulse timer
sudo install -m 644 systemd/linux-symbiont.service /etc/systemd/system/
sudo install -m 644 systemd/linux-symbiont.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now linux-symbiont.timer
```

---

## 🔧 Operations & Kill-Switch

- **Check host status:** `sudo /usr/local/bin/symbiont.py --status`
- **Run manual pulse:** `sudo /usr/local/bin/symbiont.py --check`
- **Update baseline after system upgrades:** `sudo /usr/local/bin/symbiont.py --rebaseline`
- **Instant pause (kill-switch):** `sudo touch /run/linux-symbiont.paused`
- **Disable completely:** `sudo systemctl disable --now linux-symbiont.timer`

---

## 🔒 Security & Ethics

- Zero external dependencies (Python 3 standard library + `systemd` + `ss`).
- All state, baseline, and append-only audit logs are stored with `0600` permissions.
- Strictly defensive tool designed for personal and authorized host protection.

## ☕ Support

If you find this project useful, consider supporting my work on **Ko-fi**:

[![ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/abraaolucas)

---

## 📄 License

MIT License — see [LICENSE](LICENSE).
