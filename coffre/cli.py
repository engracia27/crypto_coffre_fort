"""Interface en ligne de commande par menus numérotés.

Lancer :  python -m coffre.cli
"""

import getpass
import sys
from pathlib import Path

from . import roles, vault
from .session import Session, initialiser

DOSSIER_PARTAGE = Path("shared")
DOSSIER_CLES = Path("keys")

ERREURS = (
    PermissionError,
    FileNotFoundError,
    FileExistsError,
    ValueError,
    vault.IntegrityError,
    roles.RolesIntegrityError,
)


def _liste(texte):
    """'a, b' -> ['a', 'b'] ; chaîne vide -> []."""
    return [m.strip() for m in texte.split(",") if m.strip()]


def _oui(reponse):
    return reponse.strip().lower() in ("o", "oui", "y", "yes")


class Menu:
    """Menus numérotés. entree, sortie et saisir_mdp sont remplaçables pour les tests."""

    def __init__(self, session, entree=input, sortie=print, saisir_mdp=getpass.getpass):
        self.s = session
        self.entree = entree
        self.sortie = sortie
        self.saisir_mdp = saisir_mdp

    # ---------- outils de saisie ----------

    def _choisir(self, titre, options):
        self.sortie(f"\n=== {titre} ===")
        for numero, libelle in options:
            self.sortie(f"  {numero}. {libelle}")
        valides = [numero for numero, _ in options]
        while True:
            choix = self.entree("Votre choix : ").strip()
            if choix in valides:
                return choix
            self.sortie(f"  Tapez un numéro parmi : {', '.join(valides)}")

    def _demander(self, question, vide_ok=False):
        while True:
            reponse = self.entree(f"{question} : ").strip()
            if reponse or vide_ok:
                return reponse
            self.sortie("  Cette réponse est obligatoire.")

    def _nouveau_mot_de_passe(self):
        mdp = self.saisir_mdp("Mot de passe : ")
        if not mdp:
            raise ValueError("le mot de passe ne peut pas être vide")
        if self.saisir_mdp("Confirmer : ") != mdp:
            raise ValueError("les mots de passe ne correspondent pas")
        return mdp

    def _mot_de_passe(self):
        return self.saisir_mdp("Mot de passe : ")

    # ---------- boucle principale ----------

    def lancer(self):
        self.sortie("Coffre-fort de fichiers partagés")
        if not self._coffre_initialise():
            self._premier_demarrage()
        while True:
            try:
                if self.s.membre is None:
                    quitter = self._menu_visiteur()
                else:
                    quitter = self._menu_membre()
            except ERREURS as exc:
                self.sortie(f"✗ {exc}")
                continue
            except (EOFError, KeyboardInterrupt):
                self.sortie("")
                break
            if quitter:
                break
        self.s.deconnecter()
        return 0

    def _coffre_initialise(self):
        return (self.s.partage / roles.ROLES_DIR).is_dir()

    def _premier_demarrage(self):
        """Premier lancement : on crée l'administrateur, puis il est connecté directement."""
        self.sortie("\n=== Première installation ===")
        self.sortie("Veuillez initialiser l'administrateur du coffre.")
        while True:
            try:
                admin = self._demander("Identifiant de l'administrateur")
                mdp = self._nouveau_mot_de_passe()
                initialiser(self.s.partage, self.s.cles, admin, mdp.encode("utf-8"))
                self.s.connecter(admin, mdp.encode("utf-8"))
                self.sortie(f"✓ Coffre initialisé. Connecté en tant que {admin}")
                return
            except ERREURS as exc:
                self.sortie(f"✗ {exc}")

    # ---------- menu visiteur (non connecté) ----------

    def _menu_visiteur(self):
        choix = self._choisir("Coffre-fort", [
            ("1", "Se connecter"),
            ("0", "Quitter"),
        ])
        if choix == "1":
            self._connecter()
            return False
        return True

    def _connecter(self):
        membre = self._demander("Identifiant")
        self.s.connecter(membre, self._mot_de_passe().encode("utf-8"))
        self.sortie(f"✓ Connecté en tant que {membre}")

    # ---------- menu membre (connecté) ----------

    def _menu_membre(self):
        choix = self._choisir(f"Connecté : {self.s.membre}", [
            ("1", "Voir les fichiers accessibles"),
            ("2", "Ajouter ou modifier un fichier"),
            ("3", "Télécharger un fichier"),
            ("4", "Voir les droits d'un fichier"),
            ("5", "Voir l'historique d'un fichier"),
            ("6", "Partager un fichier"),
            ("7", "Révoquer l'accès d'un membre (admin)"),
            ("8", "Administration (admin)"),
            ("9", "Se déconnecter"),
            ("0", "Quitter"),
        ])
        if choix == "0":
            return True
        if choix == "1":
            self._lister()
        elif choix == "2":
            self._ajouter()
        elif choix == "3":
            self._telecharger()
        elif choix == "4":
            self._droits()
        elif choix == "5":
            self._historique()
        elif choix == "6":
            self._partager()
        elif choix == "7":
            self._revoquer()
        elif choix == "8":
            self._menu_admin()
        elif choix == "9":
            self.s.deconnecter()
            self.sortie("✓ Déconnecté, les clés ont été effacées de la mémoire")
        return False

    def _lister(self):
        fichiers = self.s.lister()
        if not fichiers:
            self.sortie("(aucun fichier accessible)")
        for nom, n in fichiers:
            self.sortie(f"  {nom}  (version {n})")

    def _ajouter(self):
        nom = self._demander("Nom du fichier dans le coffre")
        chemin = self._demander("Chemin du fichier sur votre PC")
        lecteurs = _liste(self._demander(
            "Lecteurs, séparés par des virgules (vide = aucun)", vide_ok=True))
        editeurs_saisis = self._demander(
            "Éditeurs, séparés par des virgules (vide = inchangé)", vide_ok=True)
        editeurs = _liste(editeurs_saisis) if editeurs_saisis else None
        data = Path(chemin.strip('"')).read_bytes()
        n = self.s.ajouter(nom, data, vers=lecteurs, editeurs=editeurs)
        self.sortie(f"✓ {nom} : version {n} enregistrée")

    def _telecharger(self):
        nom = self._demander("Nom du fichier")
        sortie = self._demander("Enregistrer sous (chemin)")
        version_saisie = self._demander("Numéro de version (vide = la dernière)", vide_ok=True)
        version = int(version_saisie) if version_saisie else None
        data = self.s.telecharger(nom, version=version)
        Path(sortie.strip('"')).write_bytes(data)
        self.sortie(f"✓ {nom} enregistré dans {sortie}")

    def _droits(self):
        nom = self._demander("Nom du fichier")
        d = self.s.droits(nom)
        self.sortie(f"  propriétaire : {d['proprietaire']}")
        self.sortie(f"  lecteurs     : {', '.join(d['lecteurs'])}")
        self.sortie(f"  éditeurs     : {', '.join(d['editeurs'])}")

    def _historique(self):
        nom = self._demander("Nom du fichier")
        versions = self.s.historique(nom)
        if not versions:
            self.sortie("(aucune version lisible)")
        for n in versions:
            self.sortie(f"  version {n}")

    def _partager(self):
        nom = self._demander("Nom du fichier")
        avec = self._demander("Membre à qui donner l'accès")
        edition = _oui(self._demander("Donner aussi le droit de modifier ? (o/n)", vide_ok=True))
        self.s.partager(nom, avec, edition=edition)
        droit = "la lecture et l'édition" if edition else "la lecture"
        self.sortie(f"✓ {avec} a maintenant {droit} sur {nom}")

    def _revoquer(self):
        nom = self._demander("Nom du fichier")
        cible = self._demander("Membre à retirer")
        n = self.s.revoquer(nom, cible)
        self.sortie(f"✓ {cible} n'a plus accès à {nom} (version {n})")

    # ---------- administration ----------

    def _menu_admin(self):
        choix = self._choisir("Administration", [
            ("1", "Créer un membre"),
            ("2", "Voir les administrateurs"),
            ("3", "Nommer un administrateur"),
            ("4", "Retirer un administrateur"),
            ("5", "Vérifier le journal"),
            ("6", "Donner accès au journal à un membre"),
            ("0", "Retour"),
        ])
        if choix == "1":
            identifiant = self._demander("Identifiant du nouveau membre")
            self.s.ajouter_membre(identifiant, self._nouveau_mot_de_passe().encode("utf-8"))
            self.sortie(f"✓ Membre créé : {identifiant}")
        elif choix == "2":
            for admin in self.s.administrateurs():
                self.sortie(f"  {admin}")
        elif choix == "3":
            identifiant = self._demander("Identifiant à nommer administrateur")
            self.s.ajouter_admin(identifiant)
            self.sortie(f"✓ {identifiant} est administrateur")
        elif choix == "4":
            identifiant = self._demander("Identifiant à retirer du statut d'administrateur")
            self.s.retirer_admin(identifiant)
            self.sortie(f"✓ {identifiant} n'est plus administrateur")
        elif choix == "5":
            n = self.s.verifier_journal()
            self.sortie(f"✓ journal intact : {n} entrée(s)")
        elif choix == "6":
            identifiant = self._demander("Membre qui recevra la clé du journal")
            self.s.accorder_journal(identifiant)
            self.sortie(f"✓ clé du journal accordée à {identifiant}")


def main():
    s = Session(DOSSIER_PARTAGE, DOSSIER_CLES)
    return Menu(s).lancer()


if __name__ == "__main__":
    sys.exit(main())