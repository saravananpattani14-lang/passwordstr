# 🔒 PassGuard — Password Strength Analyzer

A full-stack cybersecurity portfolio project demonstrating secure password analysis, breach detection, and cryptographic best practices.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)
![Flask](https://img.shields.io/badge/Flask-2.3%2B-black?logo=flask)
![SQLite](https://img.shields.io/badge/SQLite-3-blue?logo=sqlite)
![License](https://img.shields.io/badge/License-MIT-green)

---

## 📸 Screenshots

> Add your screenshots here after running the project:
> `screenshots/analyzer.png`, `screenshots/generator.png`, `screenshots/history.png`

---

## ✨ Features

### 🔍 Password Strength Analysis
- Real-time scoring (0–100) with animated progress bar
- Checks: length, uppercase, lowercase, digits, symbols, repeats, sequences, common passwords, dictionary words
- Shannon entropy calculation (bits of randomness)
- Estimated crack time for **online throttled** and **offline GPU** attacks

### 💡 Password Suggestions
- Plain-English explanation of every weakness found
- Actionable improvement tips
- Generate 3 cryptographically secure alternatives instantly

### 🔁 Password Reuse Detection
- Passwords stored as **salted SHA-256 hashes** — never plaintext
- Compare new passwords against your stored history
- Constant-time hash comparison to prevent timing attacks

### ⚡ Secure Password Generator
- Choose length (8–64), character sets, or passphrase mode
- Backed by Python's `secrets` module (OS-level CSPRNG)
- One-click copy to clipboard

### 🌐 HaveIBeenPwned Integration
- k-Anonymity API: only the first 5 chars of your SHA-1 hash are sent
- Your full password **never leaves your machine/server**
- Shows how many times the password appeared in breach dumps

### 📄 PDF Report Export
- Download a full security report for any analyzed password
- Includes score, crack times, weaknesses, suggestions, char breakdown

### 🎨 Beautiful UI
- Dark & Light theme with persistent preference
- Semicircular entropy gauge (HTML5 Canvas)
- Responsive design — works on mobile
- Smooth animated score counter

---

## 🏗 Project Structure

```
password-strength-analyzer/
│
├── app.py                  ← Flask app: routes, API endpoints
├── password_checker.py     ← Core analysis engine
├── password_generator.py   ← Cryptographic password generator
├── utils.py                ← Hashing, verification, word lists
├── requirements.txt        ← Python dependencies
├── .gitignore
├── README.md
│
├── templates/
│   └── index.html          ← Single-page HTML5 UI
│
├── static/
│   ├── style.css           ← Dark/light theme, responsive
│   └── script.js           ← Vanilla JS: live analysis, generator, history
│
├── database.db             ← SQLite (auto-created on first run)
└── screenshots/            ← Add screenshots here
```

---

## 🚀 Installation & Setup

### Prerequisites
- Python 3.10 or higher
- pip

### Steps

```bash
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/password-strength-analyzer.git
cd password-strength-analyzer

# 2. Create a virtual environment (recommended)
python -m venv venv

# Activate it:
# Linux/macOS:
source venv/bin/activate
# Windows:
venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the app
python app.py
```

### 5. Open in your browser
```
http://localhost:5000
```

The SQLite database (`database.db`) is created automatically on first run.

---

## 🔧 Configuration

| Variable       | Default                   | Description                             |
|----------------|---------------------------|-----------------------------------------|
| `SECRET_KEY`   | Random (each restart)     | Set via env var for persistent sessions |
| `PORT`         | 5000                      | Change in `app.py` last line            |
| `DATABASE`     | `./database.db`           | SQLite file path                        |

To set a persistent secret key:
```bash
export SECRET_KEY="your-random-secret-here"
python app.py
```

---

## 🛡 Security Decisions Explained

| Decision | Why |
|---|---|
| `secrets` module for generation | OS-level CSPRNG — not predictable like `random` |
| Salted SHA-256 for storage | Each password gets a unique random salt; same password → different hash |
| `hmac.compare_digest` | Constant-time comparison — prevents timing side-channel attacks |
| Parameterised SQL (`?`) | Prevents SQL injection attacks |
| HIBP k-anonymity | Only 5-char hash prefix sent — full hash never transmitted |
| No plaintext storage | Passwords are hashed immediately; originals discarded |
| Input length cap (512 chars) | Prevents ReDoS / DoS via oversized inputs |
| XSS escaping in JS | `escapeHtml()` on all server data before DOM insertion |

> **Production Note:** For a production deployment, replace SHA-256+salt with `bcrypt` or `argon2` (see `requirements.txt` for migration instructions).

---

## 🧰 Technologies Used

| Layer      | Technology              |
|------------|-------------------------|
| Backend    | Python 3, Flask         |
| Database   | SQLite (stdlib)         |
| Hashing    | hashlib + hmac (stdlib) |
| Generation | secrets (stdlib)        |
| PDF        | ReportLab               |
| Frontend   | HTML5, CSS3, JavaScript |
| Fonts      | Google Fonts (Space Grotesk, Inter) |
| Charts     | HTML5 Canvas API        |
| Breach API | HaveIBeenPwned v3       |

---

## 🗺 Future Improvements

- [ ] Replace SHA-256 with `bcrypt` or `argon2` for password storage
- [ ] Flask-WTF CSRF tokens on all forms
- [ ] User accounts with login (Flask-Login)
- [ ] Rate limiting on API endpoints (Flask-Limiter)
- [ ] Password expiry reminders
- [ ] Full EFF Diceware word list for passphrase generation
- [ ] Browser extension version
- [ ] Docker deployment config

---

## 📖 Learning Outcomes

After studying this project you will understand:
- How password strength is measured mathematically (entropy)
- Why `secrets` is required over `random` for security
- How k-anonymity protects users in breach-checking APIs
- Why constant-time comparison prevents timing attacks
- How salted hashing protects stored passwords
- SQL injection prevention with parameterised queries
- XSS prevention in JavaScript frontend code

---

## ⚠️ Disclaimer

> This project is for **educational and portfolio purposes only**.  
> Do **not** enter real passwords you use into any web tool you don't fully trust and control.  
> This app is designed to be run **locally** on your own machine.

---

## 📄 License

MIT License — free to use, modify, and distribute.  
© 2025 — Built with Python, Flask, and ❤️

---

## 🏷 GitHub Topics / Tags

`cybersecurity` `password-security` `flask` `python` `sqlite` `entropy` `password-generator` `portfolio-project` `security-tools` `haveibeenpwned` `beginner-friendly`
