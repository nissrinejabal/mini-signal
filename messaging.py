import base64, json, os, hashlib
from datetime import datetime, timezone
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Paramètres imposés par le sujet
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)

# ---------- petits outils ----------
def b64(data):            # octets -> texte
    return base64.b64encode(data).decode()

def unb64(text):          # texte -> octets
    return base64.b64decode(text)

def canonical(data):      # dict -> toujours les mêmes octets
    return json.dumps(data, sort_keys=True).encode()

def load_public(name, usage):
    return serialization.load_pem_public_key(Path(f"keys/{name}_{usage}_public.pem").read_bytes())

def load_private(name, usage, password):
    return serialization.load_pem_private_key(
        Path(f"keys/{name}_{usage}_private.pem").read_bytes(), password=password.encode())

def fingerprint(data):    # empreinte SHA-256 (comparaison seulement)
    return hashlib.sha256(data).hexdigest()

# ---------- ENVOI (Alice) ----------
def send(sender, recipient, text, password):
    from directory import get_verified_public

    # 1. Clé AES fraîche + nonce
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)

    # 2. En-tête = AAD (lisible mais authentifié)
    header = {"from": sender, "to": recipient,
              "date": datetime.now(timezone.utc).isoformat()}

    # 3. Chiffrement AES-GCM avec l'en-tête en AAD
    ciphertext = AESGCM(aes_key).encrypt(nonce, text.encode(), canonical(header))

    # 4. Clé AES chiffrée pour le destinataire (RSA-OAEP), avec la clé du CERTIFICAT vérifié
    encrypted_key = get_verified_public(recipient, "enc").encrypt(aes_key, OAEP)

    msg = {"header": header, "nonce": b64(nonce),
           "encrypted_key": b64(encrypted_key), "ciphertext": b64(ciphertext)}

    # 5. Signature RSA-PSS de TOUT (en-tête, nonce, clé chiffrée, chiffré)
    signature = load_private(sender, "sig", password).sign(canonical(msg), PSS, hashes.SHA256())
    msg["signature"] = b64(signature)
    return msg

# ---------- RÉCEPTION (Bob) ----------
def receive(msg, recipient, password):
    from directory import get_verified_public
    header = msg["header"]

    # 1. Vérifier la signature AVANT de déchiffrer, avec la clé du CERTIFICAT vérifié
    signed = {k: msg[k] for k in ["header", "nonce", "encrypted_key", "ciphertext"]}
    get_verified_public(header["from"], "sig").verify(unb64(msg["signature"]), canonical(signed),
                                                      PSS, hashes.SHA256())

    # 2. Récupérer la clé AES (RSA-OAEP)
    aes_key = load_private(recipient, "enc", password).decrypt(unb64(msg["encrypted_key"]), OAEP)

    # 3. Déchiffrer avec la MÊME AAD
    return AESGCM(aes_key).decrypt(unb64(msg["nonce"]), unb64(msg["ciphertext"]),
                                   canonical(header)).decode()