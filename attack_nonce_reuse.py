import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CONNU  = b"Bonjour Bob, voici le code du coffre :"           # l'attaquant connaît ce message
SECRET = b"Le code secret est 7391, ne le dis a personne"    # il veut retrouver celui-ci

def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def attaque(c1, c2, connu):
    # [:-16] = on enlève le tag de 16 octets à la fin de chaque chiffré
    return xor(xor(c1[:-16], c2[:-16]), connu)

# ===== Version VULNÉRABLE : même clé, même nonce =====
print("=== Version vulnérable (nonce fixe) ===")
cle = AESGCM.generate_key(bit_length=256)
NONCE_FIXE = b"\x00" * 12                                   # ERREUR : toujours le même nonce
c1 = AESGCM(cle).encrypt(NONCE_FIXE, CONNU, None)
c2 = AESGCM(cle).encrypt(NONCE_FIXE, SECRET, None)
print("L'attaquant retrouve :", attaque(c1, c2, CONNU))

# ===== Version CORRIGÉE : clé et nonce neufs à chaque message =====
print("\n=== Version corrigée (clé + nonce frais) ===")
c1 = AESGCM(AESGCM.generate_key(bit_length=256)).encrypt(os.urandom(12), CONNU, None)
c2 = AESGCM(AESGCM.generate_key(bit_length=256)).encrypt(os.urandom(12), SECRET, None)
print("L'attaquant obtient :", attaque(c1, c2, CONNU))
print("-> des octets aléatoires : le secret est protégé.")