"""
messaging.py — Chiffrement hybride, authentification et signature des messages.

Envoi (Alice -> Bob) :
  1. Clé AES-GCM fraîche de 256 bits + nonce de 12 octets (os.urandom, jamais random).
  2. En-tête {expéditeur, destinataire, date, nom de fichier} utilisé comme AAD :
     authentifié mais lisible.
  3. Contenu chiffré avec AES-GCM (clé, nonce, AAD).
  4. Clé AES chiffrée pour Bob avec RSA-OAEP (SHA-256, MGF1-SHA-256).
  5. Alice signe avec RSA-PSS une représentation déterministe de
     {en-tête, nonce, clé AES chiffrée, chiffré}.

Réception (Bob) :
  1. Vérifie la signature avec la clé publique de signature d'Alice -> sinon REFUS.
  2. Déchiffre la clé AES avec sa clé privée RSA-OAEP.
  3. Déchiffre avec AES-GCM en fournissant la même AAD -> échec si modification.
"""

import base64
import json
import os
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import keys

# Paramètres imposés par le sujet
OAEP_PADDING = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)
PSS_PADDING = padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()),
    salt_length=padding.PSS.MAX_LENGTH,
)
NONCE_SIZE = 12  # octets


class MessageRejected(Exception):
    """Levée quand un message doit être refusé (signature ou intégrité invalide)."""


# ---------- Outils d'encodage ----------

def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text)


def canonical_bytes(data: dict) -> bytes:
    """Représentation déterministe : mêmes données -> toujours les mêmes octets
    (clés triées). Les valeurs binaires sont déjà en base64."""
    return json.dumps(data, sort_keys=True).encode("utf-8")


def _signed_part(msg: dict) -> bytes:
    """Les champs couverts par la signature : en-tête, nonce, clé AES chiffrée, chiffré."""
    return canonical_bytes({
        "header": msg["header"],
        "nonce": msg["nonce"],
        "encrypted_key": msg["encrypted_key"],
        "ciphertext": msg["ciphertext"],
    })


# ---------- Envoi ----------

def encrypt_message(sender: str, recipient: str, content: bytes,
                    sender_password: str, filename: str | None = None) -> dict:
    """Chiffre et signe un message (ou un fichier). Renvoie un dict sérialisable en JSON."""

    # 1. Clé AES-256 fraîche et nonce de 12 octets (générateurs cryptographiques)
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(NONCE_SIZE)  # nouvelle clé à chaque message -> nonce jamais réutilisé avec elle

    # 2. En-tête = AAD (authentifié, non chiffré)
    header = {
        "from": sender,
        "to": recipient,
        "date": datetime.now(timezone.utc).isoformat(),
        "filename": filename,
    }
    aad = canonical_bytes(header)

    # 3. Chiffrement du contenu avec AES-GCM
    ciphertext = AESGCM(aes_key).encrypt(nonce, content, aad)

    # 4. Chiffrement de la clé AES pour le destinataire avec RSA-OAEP
    recipient_enc_pub = keys.load_public(recipient, "enc")
    encrypted_key = recipient_enc_pub.encrypt(aes_key, OAEP_PADDING)

    msg = {
        "header": header,
        "nonce": b64e(nonce),
        "encrypted_key": b64e(encrypted_key),
        "ciphertext": b64e(ciphertext),
    }

    # 5. Signature RSA-PSS par l'expéditeur
    sender_sig_priv = keys.load_private(sender, "sig", sender_password)
    signature = sender_sig_priv.sign(_signed_part(msg), PSS_PADDING, hashes.SHA256())
    msg["signature"] = b64e(signature)
    return msg


# ---------- Réception ----------

def decrypt_message(msg: dict, recipient: str, recipient_password: str) -> bytes:
    """Vérifie puis déchiffre un message. Lève MessageRejected en cas de problème."""
    header = msg["header"]

    if header["to"] != recipient:
        raise MessageRejected("Ce message n'est pas destiné à cet utilisateur.")

    # 1. Vérification de la signature AVANT tout déchiffrement
    sender_sig_pub = keys.load_public(header["from"], "sig")
    try:
        sender_sig_pub.verify(b64d(msg["signature"]), _signed_part(msg),
                              PSS_PADDING, hashes.SHA256())
    except InvalidSignature:
        raise MessageRejected("Signature invalide : expéditeur non authentifié ou message modifié.")

    # 2. Déchiffrement de la clé AES avec RSA-OAEP
    recipient_enc_priv = keys.load_private(recipient, "enc", recipient_password)
    try:
        aes_key = recipient_enc_priv.decrypt(b64d(msg["encrypted_key"]), OAEP_PADDING)
    except ValueError:
        raise MessageRejected("Impossible de déchiffrer la clé AES.")

    # 3. Déchiffrement AES-GCM avec la même AAD (l'en-tête)
    aad = canonical_bytes(header)
    try:
        return AESGCM(aes_key).decrypt(b64d(msg["nonce"]), b64d(msg["ciphertext"]), aad)
    except InvalidTag:
        raise MessageRejected("Échec AES-GCM : contenu ou en-tête modifié.")
