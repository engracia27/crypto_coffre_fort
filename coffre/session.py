"""Session : un membre connecté agit sur le coffre avec ses propres clés.

Les clés privées du membre restent en mémoire pendant la connexion.
Les actions importantes sont écrites dans le journal signé (HMAC).
"""

from pathlib import Path

from . import journal, keystore, roles, vault


def initialiser(partage, cles, admin, mot_de_passe, protection="pem"):
    """Crée le premier administrateur, les rôles et la clé du journal. À faire une seule fois."""
    partage = Path(partage)
    cles = Path(cles)
    keystore.create_member(cles, partage, admin, mot_de_passe, protect=protection)
    _, sig = keystore.load_member_keys(cles, admin, mot_de_passe)
    roles.create_roles(partage, admin, sig)
    journal.create_hmac_key(partage, [admin])


class Session:
    def __init__(self, partage, cles):
        self.partage = Path(partage)
        self.cles = Path(cles)
        self.membre = None
        self._enc = None
        self._sig = None

    # ---------- connexion ----------

    def connecter(self, membre, mot_de_passe):
        enc, sig = keystore.load_member_keys(self.cles, membre, mot_de_passe)
        self.membre, self._enc, self._sig = membre, enc, sig

    def deconnecter(self):
        self.membre = None
        self._enc = None
        self._sig = None

    def _exiger_connexion(self):
        if self.membre is None:
            raise PermissionError("connectez-vous d'abord (commande connexion)")

    def exiger_admin(self):
        self._exiger_connexion()
        roles.require_admin(self.partage, self.membre)

    # ---------- journal ----------

    def _journal(self):
        cle = journal.load_hmac_key(self.partage, self.membre, self._enc)
        return journal.Journal(self.partage, cle)

    def _journaliser(self, action, cible, version=None):
        self._journal().append(self.membre, action, cible, version)

    # ---------- fichiers ----------

    def ajouter(self, nom, data, vers=None, editeurs=None):
        self._exiger_connexion()
        n = vault.add_file(
            self.partage, self.membre, self._sig, nom, data,
            lecteurs=vers or [], editeurs=editeurs,
        )
        self._journaliser("ajouter", nom, n)
        return n

    def telecharger(self, nom, version=None):
        self._exiger_connexion()
        data = vault.read_file(self.partage, self.membre, self._enc, nom, version)
        self._journaliser("telecharger", nom, version)
        return data

    def lister(self):
        self._exiger_connexion()
        return vault.list_files(self.partage, self.membre)

    def historique(self, nom):
        self._exiger_connexion()
        return vault.versions_accessibles(self.partage, nom, self.membre)

    def droits(self, nom):
        self._exiger_connexion()
        return vault.droits(self.partage, nom)

    def partager(self, nom, avec, edition=False):
        self._exiger_connexion()
        vault.grant_access(
            self.partage, nom, self.membre, self._enc, self._sig, avec, edition=edition,
        )
        action = "partager-edition" if edition else "partager"
        self._journaliser(action, f"{nom} -> {avec}")

    def revoquer(self, nom, cible):
        self._exiger_connexion()
        n = vault.revoke_member(self.partage, nom, self.membre, self._enc, self._sig, cible)
        self._journaliser("revoquer", f"{nom} -> {cible}", n)
        return n

    # ---------- membres et administrateurs ----------

    def ajouter_membre(self, identifiant, mot_de_passe, protection="pem"):
        self.exiger_admin()
        keystore.create_member(
            self.cles, self.partage, identifiant, mot_de_passe, protect=protection,
        )
        journal.grant_hmac_access(self.partage, self.membre, self._enc, identifiant)
        self._journaliser("membre-ajouter", identifiant)

    def administrateurs(self):
        self._exiger_connexion()
        return roles.current_admins(self.partage)

    def ajouter_admin(self, identifiant):
        self.exiger_admin()
        nouveaux = sorted(set(roles.current_admins(self.partage)) | {identifiant})
        roles.set_admins(self.partage, self.membre, self._sig, nouveaux)
        vault.synchroniser_admins(self.partage, self.membre, self._enc, self._sig)
        self._journaliser("admin-ajouter", identifiant)

    def retirer_admin(self, identifiant):
        self.exiger_admin()
        if identifiant == self.membre:
            raise ValueError("vous ne pouvez pas vous retirer vous-même")
        nouveaux = [a for a in roles.current_admins(self.partage) if a != identifiant]
        roles.set_admins(self.partage, self.membre, self._sig, nouveaux)
        # L'ancien admin perd l'accès aux fichiers dont il n'est pas propriétaire.
        # Les fichiers dont il est propriétaire gardent son accès (règle du propriétaire).
        for nom, _ in vault.list_files(self.partage, self.membre):
            d = vault.droits(self.partage, nom)
            if identifiant in d["lecteurs"] and identifiant != d["proprietaire"]:
                vault.revoke_member(
                    self.partage, nom, self.membre, self._enc, self._sig, identifiant,
                )
        self._journaliser("admin-retirer", identifiant)

    # ---------- journal (administration) ----------

    def verifier_journal(self):
        self._exiger_connexion()
        journal_ = self._journal()
        journal_.verify()
        return len(journal_.entries())

    def accorder_journal(self, cible):
        self.exiger_admin()
        journal.grant_hmac_access(self.partage, self.membre, self._enc, cible)
        self._journaliser("journal-accorder", cible)