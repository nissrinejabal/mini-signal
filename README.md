# mini-Signal — Messagerie sécurisée (Sujet 1)

Messagerie sécurisée en Python : chiffrement hybride AES-GCM + RSA-OAEP, signatures RSA-PSS, certificats simplifiés et démonstration d'une attaque par réutilisation de nonce.

## Installation

```bash
python -m venv venv
venv\Scripts\activate          # Mac/Linux : source venv/bin/activate
pip install cryptography
```

## Lancement

```bash
python keys.py                  # crée les clés de ca, alice, bob, eve
python test_certificats.py      # la CA certifie les utilisateurs + test certificat falsifié
python test_messaging.py        # socle : message lu, expéditeur modifié -> refusé
python attack_nonce_reuse.py    # attaque par nonce réutilisé + parade
```

## Fichiers

| Fichier | Rôle |
|---|---|
| `keys.py` | 2 paires RSA 2048 bits par utilisateur, clés privées protégées par mot de passe |
| `messaging.py` | `send()` et `receive()` : AES-GCM + RSA-OAEP, AAD, signature RSA-PSS |
| `directory.py` | Autorité (CA) et certificats simplifiés |
| `test_messaging.py` | Démonstration du socle |
| `test_certificats.py` | Démonstration des certificats et de l'empreinte SHA-256 |
| `attack_nonce_reuse.py` | Attaque par réutilisation de nonce et parade |

Les clés privées ne sont jamais déposées sur GitHub (voir `.gitignore`).
