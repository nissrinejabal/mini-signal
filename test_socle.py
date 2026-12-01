"""
test_socle.py — Démonstration / test du niveau socle.
Lancer : python test_socle.py
"""

import copy

import keys
import messaging
from messaging import MessageRejected

PWD = {"alice": "demo-alice", "bob": "demo-bob", "eve": "demo-eve"}


def expect_reject(label, msg, who="bob"):
    try:
        messaging.decrypt_message(msg, who, PWD[who])
        print(f"  [ÉCHEC DU TEST] {label} : message accepté !")
    except MessageRejected as e:
        print(f"  [OK] {label} -> refusé ({e})")


def main():
    for u in PWD:
        keys.create_user(u, PWD[u])
    print("Utilisateurs créés : alice, bob, eve\n")

    msg = messaging.encrypt_message("alice", "bob", b"Rendez-vous a 18h.", PWD["alice"])
    print("1. Message normal :", messaging.decrypt_message(msg, "bob", PWD["bob"]).decode())

    print("\n2. Modifications détectées :")
    m = copy.deepcopy(msg); m["header"]["from"] = "eve"
    expect_reject("Expéditeur modifié dans l'en-tête", m)

    m = copy.deepcopy(msg); c = bytearray(messaging.b64d(m["ciphertext"])); c[0] ^= 1
    m["ciphertext"] = messaging.b64e(bytes(c))
    expect_reject("Chiffré modifié", m)

    m = copy.deepcopy(msg); m["header"]["date"] = "2000-01-01T00:00:00+00:00"
    expect_reject("Date modifiée", m)

    fake = messaging.encrypt_message("eve", "bob", b"Je suis Alice", PWD["eve"])
    fake["header"]["from"] = "alice"
    expect_reject("Eve se fait passer pour Alice", fake)

    print("\n3. Mauvais destinataire :")
    expect_reject("Eve essaie de lire le message de Bob", msg, who="eve")


if __name__ == "__main__":
    main()
