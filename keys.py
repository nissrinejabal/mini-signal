from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

def create_user(name, password):
    Path("keys").mkdir(exist_ok=True)

    for usage in ["enc", "sig"]:          # enc = chiffrement, sig = signature
        # 1. On génère une clé privée RSA de 2048 bits
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

        # 2. On enregistre la clé privée, CHIFFRÉE avec le mot de passe
        pem_private = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(password.encode()),
        )
        Path(f"keys/{name}_{usage}_private.pem").write_bytes(pem_private)

        # 3. On enregistre la clé publique, en clair (elle n'est pas secrète)
        pem_public = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        Path(f"keys/{name}_{usage}_public.pem").write_bytes(pem_public)

    print(f"Clés de {name} créées !")



create_user("ca", "motdepasse-ca")        # l'autorité est un "utilisateur" comme les autres
create_user("alice", "motdepasse-alice")
create_user("bob", "motdepasse-bob")
create_user("eve", "motdepasse-eve")      # l'attaquante, pour les tests