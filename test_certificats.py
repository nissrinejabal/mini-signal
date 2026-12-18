import copy
from messaging import send, receive

msg = send("alice", "bob", "Rendez-vous a 18h", "motdepasse-alice")
print("Message envoyé :", msg["header"])
print("Bob lit :", receive(msg, "bob", "motdepasse-bob"))

# Attaque : on change l'expéditeur
faux = copy.deepcopy(msg)
faux["header"]["from"] = "bob"
try:
    receive(faux, "bob", "motdepasse-bob")
    print("Accepté ?!")
except Exception as e:
    print("Expéditeur modifié -> refusé :", type(e).__name__, e)