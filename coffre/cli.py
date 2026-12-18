"""Interface en ligne de commande par menus numérotés.

Lancer :  python -m coffre.cli
"""

import getpass
import sys
from pathlib import Path

from . import keystore, ouverture, roles, vault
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


class Annulation(Exception):
    """L'utilisateur a choisi d'annuler l'action en cours."""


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
        """Pose une question. 'annuler' ou une réponse vide (si obligatoire) lève Annulation."""
        reponse = self.entree(f"{question} (tapez 'annuler' pour revenir) : ").strip()
        if reponse.lower() == "annuler":
            raise Annulation()
        if not reponse and not vide_ok:
            raise Annulation()
        return reponse

    def _noms_accessibles(self):
        return [nom for nom, _ in self.s.lister()]

    def _demander_fichier(self, question="Nom du fichier"):
        """Demande le nom d'un fichier déjà présent dans le coffre."""
        nom = self._demander(question)
        if not vault.FILE_NAME_RE.fullmatch(nom) or not (self.s.partage / "files" / nom).is_dir():
            raise FileNotFoundError(f"aucun fichier nommé « {nom} » dans le coffre")
        return nom

    def _demander_fichier_accessible(self, question="Nom du fichier"):
        """Comme _demander_fichier, puis vérifie que le membre connecté a accès au fichier."""
        nom = self._demander_fichier(question)
        if nom not in self._noms_accessibles():
            raise PermissionError(f"vous n'avez pas accès à « {nom} »")
        return nom

    def _demander_membre(self, question):
        """Demande l'identifiant d'un membre existant dans le coffre."""
        membre = self._demander(question)
        if membre not in keystore.list_members(self.s.partage):
            raise ValueError(f"le membre « {membre} » n'existe pas dans le coffre")
        return membre

    def _nouveau_mot_de_passe(self):
        mdp = self.saisir_mdp("Mot de passe : ")
        if not mdp:
            raise ValueError("le mot de passe ne peut pas être vide")
        if self.saisir_mdp("Confirmer : ") != mdp:
            raise ValueError("les mots de passe ne correspondent pas")
        return mdp

    def _mot_de_passe(self):
        return self.saisir_mdp("Mot de passe : ")

    def _est_admin(self):
        try:
            return self.s.membre in self.s.administrateurs()
        except ERREURS:
            return False

    # ---------- boucle principale ----------

    def lancer(self):
        self.sortie("Coffre-fort de fichiers partagés")
        if not self._coffre_initialise():
            if not self._premier_demarrage():
                self.sortie("Installation annulée. Le coffre n'a pas été créé.")
                return 0
        while True:
            try:
                if self.s.membre is None:
                    quitter = self._menu_visiteur()
                else:
                    quitter = self._menu_membre()
            except Annulation:
                self.sortie("↩ Action annulée, retour au menu.")
                continue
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
        """Premier lancement : on crée l'administrateur, puis il est connecté directement.

        Renvoie False si l'utilisateur annule (le coffre n'est alors pas créé).
        """
        self.sortie("\n=== Première installation ===")
        self.sortie("Veuillez initialiser l'administrateur du coffre.")
        while True:
            try:
                admin = self._demander("Identifiant de l'administrateur")
                mdp = self._nouveau_mot_de_passe()
                initialiser(self.s.partage, self.s.cles, admin, mdp.encode("utf-8"))
                self.s.connecter(admin, mdp.encode("utf-8"))
                self.sortie(f"✓ Coffre initialisé. Connecté en tant que {admin}")
                return True
            except Annulation:
                return False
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
            ("2", "Ajouter un nouveau fichier"),
            ("3", "Ouvrir un fichier (lire, ou modifier si vous avez le droit)"),
            ("4", "Télécharger une copie"),
            ("5", "Voir les droits d'un fichier"),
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
            self._ouvrir()
        elif choix == "4":
            self._telecharger()
        elif choix == "5":
            self._droits()
        elif choix == "6":
            self._partager()
        elif choix == "7":
            self._revoquer()
        elif choix == "8":
            # Refuse tout de suite si le membre n'est pas administrateur,
            # sans afficher le menu Administration.
            self.s.exiger_admin()
            self._menu_admin()
        elif choix == "9":
            self.s.deconnecter()
            self.sortie("✓ Déconnecté, les clés ont été effacées de la mémoire")
        return False

    def _lister(self):
        fichiers = self._noms_accessibles()
        if not fichiers:
            self.sortie("(aucun fichier accessible)")
        for nom in fichiers:
            self.sortie(f"  {nom}")

    def _ajouter(self):
        """Crée un fichier qui n'existe pas encore. Pour modifier un fichier, on utilise Ouvrir."""
        nom = self._demander("Nom du nouveau fichier dans le coffre")
        if not vault.FILE_NAME_RE.fullmatch(nom):
            raise ValueError("nom invalide : lettres, chiffres, tirets, underscores et points seulement")
        if (self.s.partage / "files" / nom).is_dir():
            raise ValueError(f"un fichier nommé « {nom} » existe déjà : utilisez Ouvrir pour le modifier")
        chemin = self._demander("Chemin du fichier sur votre PC")
        lecteurs = _liste(self._demander(
            "Lecteurs, séparés par des virgules (vide = aucun)", vide_ok=True))
        editeurs = _liste(self._demander(
            "Éditeurs, séparés par des virgules (vide = aucun)", vide_ok=True))
        data = Path(chemin.strip('"')).read_bytes()
        self.s.ajouter(nom, data, vers=lecteurs, editeurs=editeurs or None)
        self.sortie(f"✓ {nom} est enregistré dans le coffre")

    def _ouvrir(self):
        """Ouvre le fichier déchiffré dans son logiciel. Si le membre peut écrire, il peut enregistrer."""
        nom = self._demander_fichier_accessible()
        donnees = self.s.telecharger(nom)
        droits = self.s.droits(nom)
        membre = self.s.membre
        modifiable = membre == droits["proprietaire"] or membre in droits["editeurs"] or self._est_admin()

        dossier, chemin = ouverture.creer_copie(nom, donnees)
        ouverture.ouvrir_avec_appli(chemin)
        try:
            if modifiable:
                self.sortie(f"Le fichier « {nom} » est ouvert. Modifiez-le et enregistrez-le, puis revenez ici.")
                choix = self._choisir(f"Fichier ouvert : {nom}", [
                    ("1", "Enregistrer dans le coffre"),
                    ("2", "Fermer sans enregistrer"),
                ])
                if choix == "1":
                    self.s.ajouter(nom, chemin.read_bytes(), vers=droits["lecteurs"])
                    self.sortie(f"✓ {nom} est enregistré dans le coffre")
            else:
                self._choisir(f"Lecture seule : {nom}", [
                    ("1", "Fermer la copie"),
                ])
        finally:
            ouverture.effacer_copie(dossier, chemin)

    def _telecharger(self):
        nom = self._demander_fichier_accessible()
        sortie = self._demander("Enregistrer la copie sous (chemin complet)")
        Path(sortie.strip('"')).write_bytes(self.s.telecharger(nom))
        self.sortie(f"✓ copie de {nom} enregistrée dans {sortie}")

    def _droits(self):
        # Seuls les membres qui ont accès au fichier voient ses droits.
        nom = self._demander_fichier_accessible()
        d = self.s.droits(nom)
        self.sortie(f"  propriétaire : {d['proprietaire']}")
        self.sortie(f"  lecteurs     : {', '.join(d['lecteurs'])}")
        self.sortie(f"  éditeurs     : {', '.join(d['editeurs'])}")

    def _partager(self):
        nom = self._demander_fichier()
        avec = self._demander_membre("Membre à qui donner l'accès")
        edition = _oui(self._demander("Donner aussi le droit de modifier ? (o/n)", vide_ok=True))
        self.s.partager(nom, avec, edition=edition)
        droit = "la lecture et la modification" if edition else "la lecture"
        self.sortie(f"✓ {avec} a maintenant {droit} sur {nom}")

    def _revoquer(self):
        # Seul un administrateur révoque : on vérifie avant d'afficher quoi que ce soit.
        self.s.exiger_admin()
        nom = self._demander_fichier_accessible()
        lecteurs = self.s.droits(nom)["lecteurs"]
        self.sortie(f"  Lecteurs actuels : {', '.join(lecteurs)}")
        cible = self._demander_membre("Membre à retirer")
        if cible not in lecteurs:
            raise ValueError(f"« {cible} » n'a pas accès à « {nom} » : rien à révoquer")
        self.s.revoquer(nom, cible)
        self.sortie(f"✓ {cible} n'a plus accès à {nom}")

    # ---------- administration ----------

    def _menu_admin(self):
        """Reste ouvert jusqu'à '0' : on enchaîne les actions sans repasser par le menu principal."""
        while True:
            choix = self._choisir("Administration", [
                ("1", "Créer un membre"),
                ("2", "Voir les administrateurs"),
                ("3", "Nommer un administrateur"),
                ("4", "Retirer un administrateur"),
                ("5", "Vérifier le journal"),
                ("6", "Donner accès au journal à un membre"),
                ("0", "Retour au menu principal"),
            ])
            if choix == "0":
                return
            try:
                self._action_admin(choix)
            except Annulation:
                self.sortie("↩ Action annulée.")
            except ERREURS as exc:
                self.sortie(f"✗ {exc}")

    def _action_admin(self, choix):
        if choix == "1":
            identifiant = self._demander("Identifiant du nouveau membre")
            self.s.ajouter_membre(identifiant, self._nouveau_mot_de_passe().encode("utf-8"))
            self.sortie(f"✓ Membre créé : {identifiant}")
        elif choix == "2":
            for admin in self.s.administrateurs():
                self.sortie(f"  {admin}")
        elif choix == "3":
            identifiant = self._demander_membre("Membre à nommer administrateur")
            self.s.ajouter_admin(identifiant)
            self.sortie(f"✓ {identifiant} est administrateur")
        elif choix == "4":
            identifiant = self._demander_membre("Membre à retirer du statut d'administrateur")
            self.s.retirer_admin(identifiant)
            self.sortie(f"✓ {identifiant} n'est plus administrateur")
        elif choix == "5":
            n = self.s.verifier_journal()
            self.sortie(f"✓ journal intact : {n} entrée(s)")
        elif choix == "6":
            identifiant = self._demander_membre("Membre qui recevra la clé du journal")
            self.s.accorder_journal(identifiant)
            self.sortie(f"✓ clé du journal accordée à {identifiant}")


def main():
    s = Session(DOSSIER_PARTAGE, DOSSIER_CLES)
    return Menu(s).lancer()


if __name__ == "__main__":
    sys.exit(main())