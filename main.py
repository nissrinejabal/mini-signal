"""
main.py — Interface en ligne de commande de mini-Signal.

Exemples :
  python main.py create-user alice
  python main.py send alice bob --text "Bonjour Bob"
  python main.py send alice bob --file document.pdf
  python main.py receive bob messages/msg_xxx.json
"""

import argparse
import getpass
import json
import sys
from pathlib import Path

import keys
import messaging

MESSAGES_DIR = Path("messages")


def ask_password(name: str, args) -> str:
    # --password existe uniquement pour les démos/scripts ; sinon saisie masquée
    return args.password or getpass.getpass(f"Mot de passe de {name} : ")


def cmd_create_user(args):
    pwd = ask_password(args.name, args)
    keys.create_user(args.name, pwd)
    print(f"[OK] Utilisateur '{args.name}' créé (2 paires RSA 2048 bits).")


def cmd_send(args):
    if args.file:
        path = Path(args.file)
        content, filename = path.read_bytes(), path.name
    else:
        content, filename = args.text.encode("utf-8"), None

    pwd = ask_password(args.sender, args)
    msg = messaging.encrypt_message(args.sender, args.recipient, content, pwd, filename)

    MESSAGES_DIR.mkdir(exist_ok=True)
    out = MESSAGES_DIR / f"msg_{args.sender}_to_{args.recipient}_{msg['nonce'][:8].replace('/', '_')}.json"
    out.write_text(json.dumps(msg, indent=2), encoding="utf-8")
    print(f"[OK] Message chiffré et signé : {out}")


def cmd_receive(args):
    msg = json.loads(Path(args.message).read_text(encoding="utf-8"))
    pwd = ask_password(args.recipient, args)
    try:
        content = messaging.decrypt_message(msg, args.recipient, pwd)
    except messaging.MessageRejected as e:
        print(f"[REFUSÉ] {e}")
        sys.exit(1)

    h = msg["header"]
    print(f"[OK] Signature vérifiée. De : {h['from']}  À : {h['to']}  Date : {h['date']}")
    if h["filename"]:
        out = Path("received") / h["filename"]
        out.parent.mkdir(exist_ok=True)
        out.write_bytes(content)
        print(f"Fichier enregistré : {out}")
    else:
        print("Message :", content.decode("utf-8"))


def main():
    p = argparse.ArgumentParser(description="mini-Signal : messagerie sécurisée")
    p.add_argument("--password", help="(démo uniquement) mot de passe en argument")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("create-user", help="créer un utilisateur et ses clés")
    s.add_argument("name")
    s.set_defaults(func=cmd_create_user)

    s = sub.add_parser("send", help="chiffrer et signer un message")
    s.add_argument("sender")
    s.add_argument("recipient")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--text")
    g.add_argument("--file")
    s.set_defaults(func=cmd_send)

    s = sub.add_parser("receive", help="vérifier et déchiffrer un message")
    s.add_argument("recipient")
    s.add_argument("message", help="chemin du fichier .json")
    s.set_defaults(func=cmd_receive)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
