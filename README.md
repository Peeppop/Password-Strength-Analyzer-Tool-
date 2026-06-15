# Password Strength Analyzer
A Python command-line tool that evaluates the strength of user-entered passwords, checks for reuse against a local history, and suggests stronger alternatives.

## Features
Strength scoring (0–4)** based on length, character variety, patterns, and common password lists.
Entropy estimation** – rough bits of entropy to illustrate brute‑force resistance.
Reuse detection** – stores salted SHA‑256 hashes of past passwords in a local SQLite database and warns if you try to reuse one.
Strong password generator** – offers both a random passphrase and a fully random character password.
Actionable feedback** – lists strengths and weaknesses so you can improve weak passwords.

## Requirements
- Python 3.6 or later (uses only standard libraries: `re`, `string`, `secrets`, `hashlib`, `sqlite3`, `datetime`, `math`).
- No external dependencies need to be installed.

## Installation
1. Save the script as `password_analyzer.py`.

## Usage
Run the script from the terminal:
```bash
python password_analyzer.py
