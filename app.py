#!/usr/bin/env python3
import os, json, time, secrets, math, hashlib, pickle
from dataclasses import dataclass
from typing import List, Tuple
from flask import Flask, render_template, request, redirect, url_for, jsonify, flash

@dataclass
class PaillierPublicKey:
    n: int
    n2: int
    g: int

@dataclass
class PaillierPrivateKey:
    lam: int
    mu: int

def l_func(u: int, n: int) -> int:
    return (u - 1) // n

def lcm(a: int, b: int) -> int:
    return a * b // math.gcd(a, b)

def _miller_rabin(n: int, rounds: int = 32) -> bool:
    if n < 2:
        return False
    small_primes = [2,3,5,7,11,13,17,19,23,29,31,37]
    for p in small_primes:
        if n % p == 0:
            return n == p
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    import secrets as _secrets
    for _ in range(rounds):
        a = _secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True

def _random_odd(bits: int) -> int:
    import secrets as _secrets
    n = _secrets.randbits(bits)
    n |= 1
    n |= (1 << (bits - 1))
    return n

def gen_prime(bits: int) -> int:
    while True:
        n = _random_odd(bits)
        if _miller_rabin(n):
            return n

def paillier_keygen(bits: int = 512) -> Tuple[PaillierPublicKey, PaillierPrivateKey]:
    p = gen_prime(bits // 2)
    q = gen_prime(bits // 2)
    while p == q:
        q = gen_prime(bits // 2)
    n = p * q
    g = n + 1
    n2 = n * n
    lam = lcm(p - 1, q - 1)
    u = pow(g, lam, n2)
    mu = pow(l_func(u, n), -1, n)
    return PaillierPublicKey(n=n, n2=n2, g=g), PaillierPrivateKey(lam=lam, mu=mu)

def paillier_encrypt(pk: PaillierPublicKey, m: int, r: int = None) -> int:
    if m < 0 or m >= pk.n:
        raise ValueError("Plaintext out of range")
    import secrets as _secrets
    if r is None:
        while True:
            r_candidate = _secrets.randbelow(pk.n - 1) + 1
            if math.gcd(r_candidate, pk.n) == 1:
                r = r_candidate
                break
    c1 = pow(pk.g, m, pk.n2)
    c2 = pow(r, pk.n, pk.n2)
    return (c1 * c2) % pk.n2

def paillier_decrypt(pk: PaillierPublicKey, sk: PaillierPrivateKey, c: int) -> int:
    u = pow(c, sk.lam, pk.n2)
    return (l_func(u, pk.n) * sk.mu) % pk.n

@dataclass
class RSAPublicKey:
    n: int
    e: int

@dataclass
class RSAPrivateKey:
    n: int
    d: int

def rsa_keygen(bits: int = 2048) -> Tuple[RSAPublicKey, RSAPrivateKey]:
    while True:
        p = gen_prime(bits // 2)
        q = gen_prime(bits // 2)
        if p != q:
            break
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65537
    if math.gcd(e, phi) != 1:
        for cand in [3, 5, 17, 257]:
            if math.gcd(cand, phi) == 1:
                e = cand
                break
    d = pow(e, -1, phi)
    return RSAPublicKey(n=n, e=e), RSAPrivateKey(n=n, d=d)

def rsa_sign(sk: RSAPrivateKey, m_int: int) -> int:
    return pow(m_int, sk.d, sk.n)

def rsa_verify(pk: RSAPublicKey, m_int: int, sig_int: int) -> bool:
    return pow(sig_int, pk.e, pk.n) == (m_int % pk.n)

@dataclass
class LedgerEntry:
    height: int
    prev_hash: str
    ballot: dict
    hash: str

class Ledger:
    def __init__(self, path: str):
        self.path = path
        self.entries: List[LedgerEntry] = []
        self.used_tokens = set()
        if os.path.exists(self.path):
            with open(self.path, "r") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    entry = json.loads(line)
                    le = LedgerEntry(**entry)
                    self.entries.append(le)
                    self.used_tokens.add(le.ballot["voter_token"])

    def _entry_hash(self, height: int, prev_hash: str, ballot: dict) -> str:
        h = hashlib.blake2b(digest_size=32)
        h.update(str(height).encode())
        h.update(prev_hash.encode())
        h.update(json.dumps(ballot, sort_keys=True).encode())
        return h.hexdigest()

    def append_ballot(self, ballot: dict) -> LedgerEntry:
        token = ballot["voter_token"]
        if token in self.used_tokens:
            raise ValueError("Token already used")
        prev_hash = self.entries[-1].hash if self.entries else "GENESIS"
        height = len(self.entries)
        h = self._entry_hash(height, prev_hash, ballot)
        entry = LedgerEntry(height=height, prev_hash=prev_hash, ballot=ballot, hash=h)
        with open(self.path, "a") as f:
            f.write(json.dumps(entry.__dict__) + "\n")
        self.entries.append(entry)
        self.used_tokens.add(token)
        return entry

    def aggregate_ciphertexts(self) -> List[int]:
        if not self.entries:
            return []
        m = len(self.entries[0].ballot["ciphertexts"])
        agg = [1] * m
        for e in self.entries:
            cvec = e.ballot["ciphertexts"]
            if len(cvec) != m:
                raise ValueError("Ballot size mismatch")
            for i in range(m):
                agg[i] = agg[i] * cvec[i]
        return agg

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(APP_DIR, "data")
os.makedirs(DATA_DIR, exist_ok=True)

LEDGER_PATH = os.path.join(DATA_DIR, "ledger.jsonl")
KEYS_PATH = os.path.join(DATA_DIR, "paillier_keys.pkl")
RSA_KEYS_PATH = os.path.join(DATA_DIR, "rsa_keys.pkl")
ISSUED_PATH = os.path.join(DATA_DIR, "issued_users.json")

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(16))

CANDIDATES = ["Alice", "Bob", "Charlie"]
ELECTION_ID = "election-2025-demo-paillier"

if os.path.exists(KEYS_PATH):
    with open(KEYS_PATH, "rb") as f:
        PK, SK = pickle.load(f)
else:
    PK, SK = paillier_keygen(bits=512)
    with open(KEYS_PATH, "wb") as f:
        pickle.dump((PK, SK), f)

if os.path.exists(RSA_KEYS_PATH):
    with open(RSA_KEYS_PATH, "rb") as f:
        RSA_PK, RSA_SK = pickle.load(f)
else:
    RSA_PK, RSA_SK = rsa_keygen(bits=1024)
    with open(RSA_KEYS_PATH, "wb") as f:
        pickle.dump((RSA_PK, RSA_SK), f)

def load_issued_users():
    if not os.path.exists(ISSUED_PATH):
        return set()
    try:
        with open(ISSUED_PATH, "r") as f:
            data = json.load(f)
            return set(data)
    except Exception:
        return set()

def save_issued_users(s):
    with open(ISSUED_PATH, "w") as f:
        json.dump(sorted(list(s)), f)

issued_users = load_issued_users()
ledger = Ledger(LEDGER_PATH)

def make_ballot(voter_token: str, choice_index: int) -> dict:
    if choice_index < 0 or choice_index >= len(CANDIDATES):
        raise ValueError("Invalid candidate")
    plaintext = [0] * len(CANDIDATES)
    plaintext[choice_index] = 1
    ciphertexts = [paillier_encrypt(PK, x) for x in plaintext]
    commitment_nonce = secrets.token_hex(16)
    commitment_input = ",".join(map(str, plaintext)) + "|" + commitment_nonce
    commitment = hashlib.sha256(commitment_input.encode()).hexdigest()
    return {
        "election_id": ELECTION_ID,
        "voter_token": voter_token,
        "ciphertexts": ciphertexts,
        "proof": {"type": "demo_zkp_stub"},
        "timestamp": time.time(),
        "voter_commitment": commitment,
    }

@app.route("/")
def index():
    stats = {"ledger_entries": len(ledger.entries), "n_candidates": len(CANDIDATES)}
    return render_template("index.html", stats=stats, candidates=CANDIDATES, election_id=ELECTION_ID)

@app.route("/authorize", methods=["GET"])
def authorize_page():
    return render_template("authorize.html", election_id=ELECTION_ID)

@app.route("/issue_token", methods=["POST"])
def issue_token_route():
    user_id = request.form.get("user_id", "").strip()
    if not user_id:
        flash("User ID required.", "error")
        return redirect(url_for("authorize_page"))
    global issued_users
    if user_id in issued_users:
        flash("A token has already been issued for this user.", "error")
        return redirect(url_for("authorize_page"))
    token_bytes = secrets.token_bytes(16)
    token_hex = token_bytes.hex()
    m_int = int(token_hex, 16)
    sig_int = rsa_sign(RSA_SK, m_int)
    sig_hex = format(sig_int, "x")
    issued_users.add(user_id)
    save_issued_users(issued_users)
    return render_template("token.html", election_id=ELECTION_ID, user_id=user_id, token=token_hex, signature=sig_hex)

@app.route("/vote", methods=["GET"])
def vote_page():
    return render_template("vote.html", candidates=CANDIDATES, election_id=ELECTION_ID)

@app.route("/submit_vote", methods=["POST"])
def submit_vote():
    try:
        token_hex = request.form.get("token", "").strip()
        sig_hex = request.form.get("signature", "").strip()
        candidate_str = request.form.get("candidate", "").strip()
        if not token_hex or not sig_hex or candidate_str == "":
            flash("Token, signature, and candidate are required.", "error")
            return redirect(url_for("vote_page"))
        try:
            candidate = int(candidate_str)
        except ValueError:
            flash("Invalid candidate choice.", "error")
            return redirect(url_for("vote_page"))
        try:
            m_int = int(token_hex, 16)
            sig_int = int(sig_hex, 16)
        except ValueError:
            flash("Invalid token or signature format.", "error")
            return redirect(url_for("vote_page"))
        if not rsa_verify(RSA_PK, m_int, sig_int):
            flash("Invalid token or signature.", "error")
            return redirect(url_for("vote_page"))
        ballot = make_ballot(voter_token=token_hex, choice_index=candidate)
        ledger.append_ballot(ballot)
        flash("Vote recorded. Receipt: {}".format(ballot["voter_commitment"]), "success")
        return redirect(url_for("vote_page"))
    except Exception as e:
        flash(f"Error: {e}", "error")
        return redirect(url_for("vote_page"))

@app.route("/results", methods=["GET"])
def results():
    agg = ledger.aggregate_ciphertexts()
    totals = []
    if agg:
        totals = [paillier_decrypt(PK, SK, c) for c in agg]
    return render_template("results.html", candidates=CANDIDATES, totals=totals, election_id=ELECTION_ID)

@app.route("/audit", methods=["GET"])
def audit():
    entries = [
        {
            "height": e.height,
            "prev_hash": e.prev_hash,
            "hash": e.hash,
            "timestamp": e.ballot.get("timestamp"),
            "commitment": e.ballot.get("voter_commitment"),
            "token_truncated": e.ballot.get("voter_token")[:8] + "..."
        }
        for e in ledger.entries
    ]
    return render_template("audit.html", entries=entries, election_id=ELECTION_ID)

@app.route("/api/public_key", methods=["GET"])
def api_public_key():
    return jsonify({"n": PK.n, "g": PK.g})

@app.route("/api/rsa_pubkey", methods=["GET"])
def api_rsa_pubkey():
    return jsonify({"n": RSA_PK.n, "e": RSA_PK.e})

if __name__ == "__main__":
    app.run(debug=True)

