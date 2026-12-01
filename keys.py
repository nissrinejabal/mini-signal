"""
keys.py — Gestion des clés des utilisateurs.

Chaque utilisateur possède DEUX paires RSA 2048 bits distinctes :
  - une paire pour le CHIFFREMENT (RSA-OAEP) ;
  - une paire pour la SIGNATURE (RSA-PSS).
Utiliser deux paires séparées évite qu'une même clé serve à deux usages
différents (bonne pratique : séparation des usages).

Les clés privées sont enregistrées en PEM, chiffrées avec un mot de passe
grâce à serialization.BestAvailableEncryption (fonction fournie par cryptography).
Les clés publiques sont enregistrées en clair (elles ne sont pas secrètes).
"""

from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

KEYS_DIR = Path("keys")          # clés privées (NE PAS déposer sur GitHub)
PUBLIC_DIR = Path("public_keys")  # clés publiques (échangées par un canal de confiance)

RSA_KEY_SIZE = 2048
PUBLIC_EXPONENT = 65537


def _generate_rsa_key():
    """Génère une clé privée RSA 2048 bits (générateur cryptographique interne)."""
    return rsa.generate_private_key(public_exponent=PUBLIC_EXPONENT, key_size=RSA_KEY_SIZE)


def _save_private(key, path: Path, password: str):
    """Enregistre une clé privée chiffrée par mot de passe."""
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password.encode("utf-8")),
    )
    path.write_bytes(pem)


def _save_public(key, path: Path):
    """Enregistre une clé publique en clair."""
    pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    path.write_bytes(pem)


def create_user(name: str, password: str):
    """Crée les deux paires RSA d'un utilisateur et les enregistre."""
    KEYS_DIR.mkdir(exist_ok=True)
    PUBLIC_DIR.mkdir(exist_ok=True)

    enc_key = _generate_rsa_key()  # paire de chiffrement
    sig_key = _generate_rsa_key()  # paire de signature (distincte)

    _save_private(enc_key, KEYS_DIR / f"{name}_enc_private.pem", password)
    _save_private(sig_key, KEYS_DIR / f"{name}_sig_private.pem", password)
    _save_public(enc_key, PUBLIC_DIR / f"{name}_enc_public.pem")
    _save_public(sig_key, PUBLIC_DIR / f"{name}_sig_public.pem")


def load_private(name: str, usage: str, password: str):
    """Charge la clé privée d'un utilisateur. usage = 'enc' ou 'sig'.
    Lève une erreur si le mot de passe est faux."""
    pem = (KEYS_DIR / f"{name}_{usage}_private.pem").read_bytes()
    return serialization.load_pem_private_key(pem, password=password.encode("utf-8"))


def load_public(name: str, usage: str):
    """Charge la clé publique d'un utilisateur. usage = 'enc' ou 'sig'."""
    pem = (PUBLIC_DIR / f"{name}_{usage}_public.pem").read_bytes()
    return serialization.load_pem_public_key(pem)
