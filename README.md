# Project - CS528 (DATA PRIVACY AND SECURITY)

CryptoVote

Lucie Valentine DA HORTA

Thomas CHAVOT

[toc]

## Overview

This project implements a **secure electronic voting system** using:

- **Paillier homomorphic encryption** for tallying votes without decryption
- **RSA signatures** for issuing anonymous voter tokens
- **A chained ledger** (blockchain-like) for auditability
- **A Flask web interface** for authorization, voting, results, and audit pages

## Project structure

app.py
data/
    ledger.jsonl
    paillier_keys.pkl
    rsa_keys.pkl
    issued_users.json
templates/
    index.html
    authorize.html
    token.html
    vote.html
    results.html
    audit.html
static/
    style.css
README.md
requirements.txt



## How to run

- clone the GitHub repository 
- `python3 -m venv venv`
- `source venv/bin/activate`
- `pip install -r requirements.txt`
- `python3 app.py`
- open the application in your browser : http://127.0.0.1:5000

