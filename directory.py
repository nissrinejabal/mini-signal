import base64, json
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from messaging import PSS, canonical, load_private, load_public

def pem(public_key):           # clé publique -> texte
    return public_key.public_bytes(serialization.Encoding.PEM,
                                   serialization.PublicFormat.SubjectPublicKeyInfo).decode()

# ---------- La CA signe un certificat ----------
def issue_certificate(name, ca_password):
    body = {"subject": name,
            "enc_public_key": pem(load_public(name, "enc")),
            "sig_public_key": pem(load_public(name, "sig")),
            "issuer": "CA-ECE"}
    signature = load_private("ca", "sig", ca_password).sign(canonical(body), PSS, hashes.SHA256())
    cert = {"body": body, "ca_signature": base64.b64encode(signature).decode()}
    Path("directory").mkdir(exist_ok=True)
    Path(f"directory/{name}.json").write_text(json.dumps(cert, indent=2))

# ---------- Bob vérifie le certificat avant d'utiliser la clé ----------
def get_verified_public(name, usage):
    cert = json.loads(Path(f"directory/{name}.json").read_text())
    body = cert["body"]
    # Vérifier la signature de la CA (seule clé à laquelle on fait confiance)
    load_public("ca", "sig").verify(base64.b64decode(cert["ca_signature"]),
                                    canonical(body), PSS, hashes.SHA256())
    if body["subject"] != name:
        raise ValueError("Certificat d'une autre personne !")
    return serialization.load_pem_public_key(body[f"{usage}_public_key"].encode())