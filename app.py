from __future__ import annotations

import json
import os
from pathlib import Path
from typing import List, Tuple

from flask import Flask, flash, redirect, render_template, request, send_from_directory, url_for

app = Flask(__name__)
app.secret_key = "rsa-course-project-secret-key"

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)
SAVE_FILE = DATA_DIR / "rsa_data.json"


# =========================
# RSA MATH IMPLEMENTATION
# =========================
def is_prime(number: int) -> bool:
    if number < 2:
        return False
    if number in (2, 3):
        return True
    if number % 2 == 0:
        return False
    divisor = 3
    while divisor * divisor <= number:
        if number % divisor == 0:
            return False
        divisor += 2
    return True


def gcd(a: int, b: int) -> int:
    while b != 0:
        a, b = b, a % b
    return abs(a)


def extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
    if b == 0:
        return a, 1, 0
    g, x1, y1 = extended_gcd(b, a % b)
    x = y1
    y = x1 - (a // b) * y1
    return g, x, y


def mod_inverse(e: int, phi: int) -> int:
    g, x, _ = extended_gcd(e, phi)
    if g != 1:
        raise ValueError("e and Φ are not coprime, so the modular inverse does not exist.")
    return x % phi


def choose_public_exponent(phi: int) -> int:
    common_values = [65537, 257, 17, 7, 5, 3]
    for candidate in common_values:
        if candidate < phi and gcd(candidate, phi) == 1:
            return candidate

    candidate = 3
    while candidate < phi:
        if gcd(candidate, phi) == 1:
            return candidate
        candidate += 2
    raise ValueError("Could not find a valid public exponent e.")


def calculate_rsa_parameters(p: int, q: int) -> dict:
    if not is_prime(p) or not is_prime(q):
        raise ValueError("Both p and q must be prime numbers.")
    if p == q:
        raise ValueError("p and q must be different prime numbers.")

    n = p * q
    phi = (p - 1) * (q - 1)
    e = choose_public_exponent(phi)
    d = mod_inverse(e, phi)

    return {
        "p": p,
        "q": q,
        "n": n,
        "phi": phi,
        "e": e,
        "d": d,
    }


def encrypt_message(plaintext: str, e: int, n: int) -> List[int]:
    encrypted = []
    for char in plaintext:
        m = ord(char)
        if m >= n:
            raise ValueError(
                f"Character '{char}' has code {m}, which must be smaller than n = {n}. Use larger primes."
            )
        encrypted.append(pow(m, e, n))
    return encrypted


def decrypt_message(cipher_numbers: List[int], d: int, n: int) -> str:
    chars = [chr(pow(value, d, n)) for value in cipher_numbers]
    return "".join(chars)


def factor_n(n: int) -> Tuple[int, int]:
    if n <= 1:
        raise ValueError("n must be greater than 1.")
    divisor = 2
    while divisor * divisor <= n:
        if n % divisor == 0:
            return divisor, n // divisor
        divisor += 1
    raise ValueError("Could not factor n. Use a smaller classroom-sized RSA modulus.")


def recover_private_key_from_public(n: int, e: int) -> dict:
    p, q = factor_n(n)
    phi = (p - 1) * (q - 1)
    d = mod_inverse(e, phi)
    return {
        "p": p,
        "q": q,
        "phi": phi,
        "d": d,
    }


# =========================
# FILE OPERATIONS
# =========================
def save_payload(payload: dict) -> None:
    with SAVE_FILE.open("w", encoding="utf-8") as file:
        json.dump(payload, file, indent=4, ensure_ascii=False)


def load_payload() -> dict | None:
    if not SAVE_FILE.exists():
        return None
    with SAVE_FILE.open("r", encoding="utf-8") as file:
        return json.load(file)


# =========================
# WEB ROUTES
# =========================
@app.route("/", methods=["GET", "POST"])
def index():
    context = {
        "parameters": None,
        "plaintext": "",
        "ciphertext": "",
        "decrypted_text": "",
        "saved_data": load_payload(),
    }

    if request.method == "POST":
        action = request.form.get("action", "")

        try:
            if action == "encrypt":
                p = int(request.form.get("p", "0"))
                q = int(request.form.get("q", "0"))
                plaintext = request.form.get("plaintext", "")

                if not plaintext:
                    raise ValueError("Please enter plaintext to encrypt.")

                params = calculate_rsa_parameters(p, q)
                cipher_list = encrypt_message(plaintext, params["e"], params["n"])
                cipher_text = " ".join(map(str, cipher_list))

                payload = {
                    "plaintext": plaintext,
                    "cipher_numbers": cipher_list,
                    "cipher_text": cipher_text,
                    "public_key": {
                        "n": params["n"],
                        "e": params["e"],
                    },
                    "parameters": params,
                }
                save_payload(payload)

                context.update(
                    {
                        "parameters": params,
                        "plaintext": plaintext,
                        "ciphertext": cipher_text,
                        "saved_data": payload,
                    }
                )
                flash("Encryption completed and data saved to data/rsa_data.json.", "success")

            elif action == "decrypt_saved":
                saved_data = load_payload()
                if not saved_data:
                    raise ValueError("No saved encrypted data was found.")

                n = int(saved_data["public_key"]["n"])
                e = int(saved_data["public_key"]["e"])
                cipher_numbers = [int(x) for x in saved_data["cipher_numbers"]]

                recovered = recover_private_key_from_public(n, e)
                decrypted_text = decrypt_message(cipher_numbers, recovered["d"], n)

                context.update(
                    {
                        "saved_data": saved_data,
                        "decrypted_text": decrypted_text,
                        "parameters": {
                            **saved_data.get("parameters", {}),
                            **recovered,
                            "n": n,
                            "e": e,
                        },
                        "ciphertext": saved_data.get("cipher_text", ""),
                        "plaintext": saved_data.get("plaintext", ""),
                    }
                )
                flash("Saved file loaded and successfully decrypted.", "success")

            elif action == "decrypt_manual":
                n = int(request.form.get("public_n", "0"))
                e = int(request.form.get("public_e", "0"))
                cipher_text = request.form.get("ciphertext_input", "").strip()
                if not cipher_text:
                    raise ValueError("Please enter encrypted numbers to decrypt.")

                cipher_numbers = [int(value) for value in cipher_text.split()]
                recovered = recover_private_key_from_public(n, e)
                decrypted_text = decrypt_message(cipher_numbers, recovered["d"], n)

                context.update(
                    {
                        "decrypted_text": decrypted_text,
                        "ciphertext": cipher_text,
                        "parameters": {
                            **recovered,
                            "n": n,
                            "e": e,
                        },
                    }
                )
                flash("Manual decryption completed.", "success")

            else:
                flash("Unknown action.", "error")

        except Exception as error:  # noqa: BLE001
            flash(str(error), "error")

    return render_template("index.html", **context)


@app.route("/download")
def download_file():
    if not SAVE_FILE.exists():
        flash("No saved file is available yet.", "error")
        return redirect(url_for("index"))
    return send_from_directory(DATA_DIR, SAVE_FILE.name, as_attachment=True)


if __name__ == "__main__":
    app.run(debug=True)
