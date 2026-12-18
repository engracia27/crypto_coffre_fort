"""Interface graphique tkinter du coffre-fort.

Lancer :  python -m coffre.gui
"""

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from . import keystore, ouverture, roles, vault
from .session import Session, initialiser

DOSSIER_PARTAGE = Path("shared")
DOSSIER_CLES = Path("keys")

ERREURS = (
    PermissionError,
    FileNotFoundError,
    FileExistsError,
    ValueError,
    OSError,
    vault.IntegrityError,
    roles.RolesIntegrityError,
)

COULEURS = {
    "fond": "#F1F8F2",
    "carte": "#FFFFFF",
    "bandeau": "#1B5E20",
    "texte": "#1F2D23",
    "primaire": "#2E7D32",
    "secondaire": "#00796B",
    "danger": "#C62828",
    "neutre": "#5D7D62",
    "statut": "#C8E6C9",
}

POLICE = "Segoe UI"


def _liste(texte):
    """'a, b' -> ['a', 'b'] ; chaîne vide -> []."""
    return [m.strip() for m in texte.split(",") if m.strip()]


class Formulaire(tk.Toplevel):
    """Petite fenêtre modale. Le résultat est un dict, ou None si l'utilisateur annule.

    Types de champs : "texte", "mdp", "fichier" (avec bouton Parcourir), "case" (oui/non).
    """

    def __init__(self, parent, titre, champs):
        super().__init__(parent)
        self.title(titre)
        self.configure(bg=COULEURS["carte"])
        self.resizable(False, False)
        self.resultat = None
        self._champs = {}
        self._mdp = set()

        cadre = ttk.Frame(self, style="Carte.TFrame", padding=24)
        cadre.pack(fill="both", expand=True)
        ttk.Label(cadre, text=titre, style="CarteTitre.TLabel").grid(row=0, column=0, sticky="w", pady=(0, 8))

        ligne = 1
        for cle, libelle, type_ in champs:
            ttk.Label(cadre, text=libelle, style="Carte.TLabel").grid(row=ligne, column=0, sticky="w", pady=(8, 2))
            ligne += 1
            if type_ == "case":
                var = tk.BooleanVar(value=False)
                ttk.Checkbutton(cadre, text="Oui", variable=var, style="Carte.TCheckbutton").grid(
                    row=ligne, column=0, sticky="w")
                self._champs[cle] = var
            elif type_ == "fichier":
                sous = ttk.Frame(cadre, style="Carte.TFrame")
                sous.grid(row=ligne, column=0, sticky="ew")
                entree = ttk.Entry(sous, width=36)
                entree.pack(side="left", fill="x", expand=True)
                ttk.Button(sous, text="Parcourir…", style="Secondaire.TButton",
                           command=lambda e=entree: self._parcourir(e)).pack(side="left", padx=(8, 0))
                self._champs[cle] = entree
            else:
                entree = ttk.Entry(cadre, width=44, show="•" if type_ == "mdp" else "")
                entree.grid(row=ligne, column=0, sticky="ew")
                if type_ == "mdp":
                    self._mdp.add(cle)
                self._champs[cle] = entree
            ligne += 1

        boutons = ttk.Frame(cadre, style="Carte.TFrame")
        boutons.grid(row=ligne, column=0, sticky="e", pady=(20, 0))
        ttk.Button(boutons, text="Annuler", style="Neutre.TButton", command=self.destroy).pack(side="left", padx=4)
        ttk.Button(boutons, text="Valider", style="Primaire.TButton", command=self._valider).pack(side="left", padx=4)
        self.bind("<Return>", lambda _e: self._valider())
        self.bind("<Escape>", lambda _e: self.destroy())

        self.transient(parent)
        self.wait_visibility()
        self.grab_set()
        self.wait_window(self)

    def _parcourir(self, entree):
        chemin = filedialog.askopenfilename(parent=self, title="Choisir un fichier")
        if chemin:
            entree.delete(0, "end")
            entree.insert(0, chemin)

    def _valider(self):
        resultat = {}
        for cle, widget in self._champs.items():
            if isinstance(widget, tk.BooleanVar):
                resultat[cle] = widget.get()
            elif cle in self._mdp:
                resultat[cle] = widget.get()
            else:
                resultat[cle] = widget.get().strip()
        self.resultat = resultat
        self.destroy()


class Application(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Coffre-fort de fichiers partagé")
        self.geometry("980x600")
        self.minsize(820, 520)
        self.configure(bg=COULEURS["fond"])
        self._styles()

        self.session = Session(DOSSIER_PARTAGE, DOSSIER_CLES)
        self._liste_visible = False

        bandeau = ttk.Frame(self, style="Bandeau.TFrame", padding=(16, 12))
        bandeau.pack(side="top", fill="x")
        ttk.Label(bandeau, text="Coffre-fort de fichiers partagé", style="Bandeau.TLabel").pack(side="left")
        self.utilisateur = ttk.Label(bandeau, text="", style="Statut.TLabel")
        self.utilisateur.pack(side="right")

        self.statut = ttk.Label(self, text="", style="Statut.TLabel", padding=(12, 6))
        self.statut.pack(side="bottom", fill="x")

        self.corps = ttk.Frame(self, style="TFrame")
        self.corps.pack(fill="both", expand=True)

        if (DOSSIER_PARTAGE / roles.ROLES_DIR).is_dir():
            self.ecran_connexion()
        else:
            self.ecran_installation()

    # ---------- style ----------

    def _styles(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TFrame", background=COULEURS["fond"])
        style.configure("Carte.TFrame", background=COULEURS["carte"])
        style.configure("Bandeau.TFrame", background=COULEURS["bandeau"])
        style.configure("TLabel", background=COULEURS["fond"], foreground=COULEURS["texte"], font=(POLICE, 10))
        style.configure("Carte.TLabel", background=COULEURS["carte"], foreground=COULEURS["texte"], font=(POLICE, 10))
        style.configure("Carte.TCheckbutton", background=COULEURS["carte"], foreground=COULEURS["texte"],
                        font=(POLICE, 10))
        style.configure("CarteTitre.TLabel", background=COULEURS["carte"], foreground=COULEURS["bandeau"],
                        font=(POLICE, 16, "bold"))
        style.configure("Titre2.TLabel", background=COULEURS["fond"], foreground=COULEURS["bandeau"],
                        font=(POLICE, 14, "bold"))
        style.configure("Bandeau.TLabel", background=COULEURS["bandeau"], foreground="white",
                        font=(POLICE, 16, "bold"))
        style.configure("Statut.TLabel", background=COULEURS["bandeau"], foreground=COULEURS["statut"],
                        font=(POLICE, 9))
        for nom in ("Primaire", "Secondaire", "Danger", "Neutre"):
            couleur = COULEURS[nom.lower()]
            style.configure(f"{nom}.TButton", background=couleur, foreground="white",
                            font=(POLICE, 10, "bold"), padding=(12, 8), borderwidth=0, focusthickness=0)
            style.map(f"{nom}.TButton",
                      background=[("active", couleur), ("pressed", couleur), ("disabled", "#B0BEC5")],
                      foreground=[("disabled", "#ECEFF1")])
        style.configure("Treeview", rowheight=30, font=(POLICE, 10), background="white",
                        fieldbackground="white", foreground=COULEURS["texte"])
        style.configure("Treeview.Heading", font=(POLICE, 10, "bold"), background="#C8E6C9",
                        foreground=COULEURS["bandeau"])
        style.map("Treeview", background=[("selected", COULEURS["secondaire"])],
                  foreground=[("selected", "white")])

    # ---------- outils d'affichage ----------

    def _effacer(self):
        self._liste_visible = False
        for widget in self.corps.winfo_children():
            widget.destroy()

    def _nouvelle_carte(self, titre, sous_titre=""):
        self._effacer()
        cadre = ttk.Frame(self.corps, style="TFrame")
        cadre.pack(fill="both", expand=True)
        carte = ttk.Frame(cadre, style="Carte.TFrame", padding=32)
        carte.place(relx=0.5, rely=0.5, anchor="center")
        ttk.Label(carte, text=titre, style="CarteTitre.TLabel").grid(row=0, column=0, sticky="w")
        if sous_titre:
            ttk.Label(carte, text=sous_titre, style="Carte.TLabel", wraplength=420).grid(
                row=1, column=0, sticky="w", pady=(4, 8))
        return carte

    def _champ(self, carte, ligne, libelle, show=""):
        ttk.Label(carte, text=libelle, style="Carte.TLabel").grid(row=ligne, column=0, sticky="w", pady=(10, 2))
        entree = ttk.Entry(carte, width=44, show=show)
        entree.grid(row=ligne + 1, column=0, sticky="ew")
        return entree

    def _essayer(self, action, succes=None, rafraichir=True):
        """Lance l'action. Affiche l'erreur si elle échoue, sinon le message de succès.

        Renvoie le résultat de l'action, ou None en cas d'erreur.
        """
        try:
            resultat = action()
        except ERREURS as exc:
            messagebox.showerror("Action impossible", str(exc), parent=self)
            return None
        if succes is not None:
            message = succes(resultat) if callable(succes) else succes
            messagebox.showinfo("Succès", message, parent=self)
        if rafraichir:
            self.rafraichir()
        return resultat

    def _nom_selectionne(self):
        sel = self.arbre.selection()
        if not sel:
            messagebox.showinfo("Aucun fichier", "Sélectionnez d'abord un fichier dans la liste.", parent=self)
            return None
        return self.arbre.item(sel[0], "values")[0]

    def _membre_existe(self, membre):
        if membre in keystore.list_members(self.session.partage):
            return True
        messagebox.showerror("Membre inconnu", f"le membre « {membre} » n'existe pas dans le coffre", parent=self)
        return False

    def _demander_membre(self, titre, libelle="Identifiant du membre"):
        v = Formulaire(self, titre, [("membre", libelle, "texte")]).resultat
        if not v or not v["membre"]:
            return None
        return v["membre"] if self._membre_existe(v["membre"]) else None

    def _est_admin(self):
        try:
            return self.session.membre in self.session.administrateurs()
        except ERREURS:
            return False

    def _exiger_admin(self):
        try:
            self.session.exiger_admin()
            return True
        except ERREURS as exc:
            messagebox.showerror("Accès refusé", str(exc), parent=self)
            return False

    # ---------- écrans ----------

    def ecran_installation(self):
        carte = self._nouvelle_carte(
            "Première installation",
            "Créez l'administrateur du coffre. Il sera connecté directement.")
        ident = self._champ(carte, 2, "Identifiant de l'administrateur")
        mdp = self._champ(carte, 4, "Mot de passe", show="•")
        conf = self._champ(carte, 6, "Confirmer le mot de passe", show="•")
        ttk.Button(carte, text="Créer le coffre", style="Primaire.TButton",
                   command=lambda: self._installer(ident, mdp, conf)).grid(
            row=8, column=0, sticky="ew", pady=(18, 0))
        conf.bind("<Return>", lambda _e: self._installer(ident, mdp, conf))
        ident.focus_set()

    def _installer(self, ident, mdp, conf):
        admin = ident.get().strip()
        mot_de_passe = mdp.get()
        if not admin:
            messagebox.showerror("Identifiant manquant", "Entrez un identifiant pour l'administrateur.", parent=self)
            return
        if not mot_de_passe:
            messagebox.showerror("Mot de passe vide", "Le mot de passe ne peut pas être vide.", parent=self)
            return
        if mot_de_passe != conf.get():
            messagebox.showerror("Mots de passe différents", "Les deux mots de passe ne correspondent pas.",
                                 parent=self)
            return
        try:
            initialiser(self.session.partage, self.session.cles, admin, mot_de_passe.encode("utf-8"))
            self.session.connecter(admin, mot_de_passe.encode("utf-8"))
        except ERREURS as exc:
            messagebox.showerror("Installation impossible", str(exc), parent=self)
            return
        self.ecran_principal()

    def ecran_connexion(self):
        carte = self._nouvelle_carte("Connexion", "Entrez votre identifiant et votre mot de passe.")
        ident = self._champ(carte, 2, "Identifiant")
        mdp = self._champ(carte, 4, "Mot de passe", show="•")

        def connecter():
            self._connecter(ident, mdp)

        ttk.Button(carte, text="Se connecter", style="Primaire.TButton", command=connecter).grid(
            row=6, column=0, sticky="ew", pady=(18, 0))
        mdp.bind("<Return>", lambda _e: connecter())
        ident.focus_set()
        self.utilisateur.config(text="")
        self.statut.config(text="Non connecté")

    def _connecter(self, ident, mdp):
        try:
            self.session.connecter(ident.get().strip(), mdp.get().encode("utf-8"))
        except ERREURS as exc:
            messagebox.showerror("Connexion impossible", str(exc), parent=self)
            return
        self.ecran_principal()

    def ecran_principal(self):
        self._effacer()
        self._liste_visible = True
        admin = self._est_admin()
        self.utilisateur.config(text=f"Connecté : {self.session.membre}" + ("  (administrateur)" if admin else ""))

        barre = ttk.Frame(self.corps, style="TFrame", padding=(16, 16, 8, 16))
        barre.pack(side="left", fill="y")
        contenu = ttk.Frame(self.corps, style="TFrame", padding=(8, 16, 16, 16))
        contenu.pack(side="left", fill="both", expand=True)

        ttk.Label(barre, text="Actions", style="Titre2.TLabel").pack(anchor="w", pady=(0, 10))
        actions = [
            ("Ajouter un nouveau fichier", self.ajouter, "Primaire"),
            ("Ouvrir (lire ou modifier)", self.ouvrir, "Primaire"),
            ("Télécharger une copie", self.telecharger, "Secondaire"),
            ("Voir les droits", self.droits, "Secondaire"),
            ("Partager", self.partager, "Secondaire"),
            ("Révoquer un accès", self.revoquer, "Danger"),
            ("Administration", self.administration, "Neutre"),
            ("Actualiser", self.rafraichir, "Neutre"),
            ("Se déconnecter", self.deconnecter, "Neutre"),
        ]
        for libelle, commande, couleur in actions:
            ttk.Button(barre, text=libelle, style=f"{couleur}.TButton", command=commande, width=24).pack(
                fill="x", pady=4)

        ttk.Label(contenu, text="Fichiers accessibles", style="Titre2.TLabel").pack(anchor="w", pady=(0, 10))
        cadre_liste = ttk.Frame(contenu, style="TFrame")
        cadre_liste.pack(fill="both", expand=True)
        self.arbre = ttk.Treeview(cadre_liste, columns=("nom",), show="headings", selectmode="browse")
        self.arbre.heading("nom", text="Fichier")
        self.arbre.column("nom", width=520, anchor="w")
        defilement = ttk.Scrollbar(cadre_liste, orient="vertical", command=self.arbre.yview)
        self.arbre.configure(yscrollcommand=defilement.set)
        self.arbre.pack(side="left", fill="both", expand=True)
        defilement.pack(side="right", fill="y")
        self.arbre.bind("<Double-1>", lambda _e: self.ouvrir())
        self.rafraichir()

    def rafraichir(self):
        if not self._liste_visible:
            return
        self.arbre.delete(*self.arbre.get_children())
        try:
            fichiers = self.session.lister()
        except ERREURS as exc:
            self.statut.config(text=f"Erreur : {exc}")
            return
        for nom, _n in fichiers:
            self.arbre.insert("", "end", values=(nom,))
        if fichiers:
            self.statut.config(text=f"{len(fichiers)} fichier(s) accessible(s)")
        else:
            self.statut.config(text="Aucun fichier accessible pour ce compte")

    # ---------- ouvrir, lire et modifier ----------

    def ouvrir(self):
        nom = self._nom_selectionne()
        if nom is None:
            return
        try:
            donnees = self.session.telecharger(nom)
            droits = self.session.droits(nom)
        except ERREURS as exc:
            messagebox.showerror("Ouverture impossible", str(exc), parent=self)
            return

        membre = self.session.membre
        modifiable = membre == droits["proprietaire"] or membre in droits["editeurs"] or self._est_admin()

        dossier, chemin = ouverture.creer_copie(nom, donnees)
        try:
            ouverture.ouvrir_avec_appli(chemin)
        except OSError as exc:
            messagebox.showerror("Ouverture impossible", f"Le fichier n'a pas pu être ouvert : {exc}", parent=self)
        self._fenetre_fichier(nom, chemin, dossier, droits, modifiable)

    def _fenetre_fichier(self, nom, chemin, dossier, droits, modifiable):
        fenetre = tk.Toplevel(self)
        fenetre.title(f"Fichier ouvert : {nom}")
        fenetre.configure(bg=COULEURS["fond"])
        fenetre.transient(self)
        cadre = ttk.Frame(fenetre, style="TFrame", padding=24)
        cadre.pack(fill="both", expand=True)
        ttk.Label(cadre, text=nom, style="Titre2.TLabel").pack(anchor="w")
        if modifiable:
            texte = ("Le fichier est ouvert dans votre logiciel.\n"
                     "Modifiez-le et enregistrez-le, puis cliquez sur « Enregistrer dans le coffre ».")
        else:
            texte = "Lecture seule : vous pouvez lire ce fichier, mais pas le modifier."
        ttk.Label(cadre, text=texte, wraplength=460, justify="left").pack(anchor="w", pady=(8, 16))

        def fermer():
            ouverture.effacer_copie(dossier, chemin)
            fenetre.destroy()

        def enregistrer():
            try:
                nouveau = chemin.read_bytes()
                self.session.ajouter(nom, nouveau, vers=droits["lecteurs"])
            except ERREURS as exc:
                messagebox.showerror("Enregistrement impossible", str(exc), parent=fenetre)
                return
            messagebox.showinfo("Enregistré", f"{nom} a été enregistré dans le coffre.", parent=fenetre)
            self.rafraichir()

        if modifiable:
            ttk.Button(cadre, text="Enregistrer dans le coffre", style="Primaire.TButton",
                       command=enregistrer).pack(fill="x", pady=4)
        ttk.Button(cadre, text="Fermer et effacer la copie", style="Neutre.TButton",
                   command=fermer).pack(fill="x", pady=4)
        fenetre.protocol("WM_DELETE_WINDOW", fermer)

    # ---------- autres actions membre ----------

    def ajouter(self):
        v = Formulaire(self, "Ajouter un nouveau fichier", [
            ("nom", "Nom du nouveau fichier dans le coffre", "texte"),
            ("chemin", "Fichier sur votre PC", "fichier"),
            ("lecteurs", "Lecteurs (séparés par des virgules, facultatif)", "texte"),
            ("editeurs", "Éditeurs (séparés par des virgules, facultatif)", "texte"),
        ]).resultat
        if v is None:
            return
        if not v["nom"] or not v["chemin"]:
            messagebox.showerror("Champs manquants", "Le nom et le fichier sont obligatoires.", parent=self)
            return
        if not vault.FILE_NAME_RE.fullmatch(v["nom"]):
            messagebox.showerror("Nom invalide",
                                 "Lettres, chiffres, tirets, underscores et points seulement.", parent=self)
            return
        if (self.session.partage / "files" / v["nom"]).is_dir():
            messagebox.showerror("Nom déjà pris",
                                 f"Un fichier nommé « {v['nom']} » existe déjà : utilisez Ouvrir pour le modifier.",
                                 parent=self)
            return

        def action():
            data = Path(v["chemin"]).read_bytes()
            return self.session.ajouter(v["nom"], data, vers=_liste(v["lecteurs"]),
                                        editeurs=_liste(v["editeurs"]) or None)

        nom = v["nom"]
        self._essayer(action, f"{nom} est enregistré dans le coffre")

    def telecharger(self):
        nom = self._nom_selectionne()
        if nom is None:
            return
        chemin = filedialog.asksaveasfilename(parent=self, initialfile=nom, title="Enregistrer une copie sous")
        if not chemin:
            return
        self._essayer(lambda: Path(chemin).write_bytes(self.session.telecharger(nom)),
                      f"Copie enregistrée : {chemin}", rafraichir=False)

    def droits(self):
        nom = self._nom_selectionne()
        if nom is None:
            return
        d = self._essayer(lambda: self.session.droits(nom), rafraichir=False)
        if d is None:
            return
        messagebox.showinfo(
            f"Droits de « {nom} »",
            f"Propriétaire : {d['proprietaire']}\n"
            f"Lecteurs : {', '.join(d['lecteurs']) or '-'}\n"
            f"Éditeurs : {', '.join(d['editeurs']) or '-'}",
            parent=self)

    def partager(self):
        nom = self._nom_selectionne()
        if nom is None:
            return
        v = Formulaire(self, f"Partager « {nom} »", [
            ("membre", "Membre à qui donner l'accès", "texte"),
            ("edition", "Donner aussi le droit de modifier", "case"),
        ]).resultat
        if v is None or not v["membre"]:
            return
        if not self._membre_existe(v["membre"]):
            return
        droit = "la lecture et la modification" if v["edition"] else "la lecture"
        membre = v["membre"]
        self._essayer(lambda: self.session.partager(nom, membre, edition=v["edition"]),
                      f"{membre} a maintenant {droit} sur {nom}")

    def revoquer(self):
        nom = self._nom_selectionne()
        if nom is None:
            return
        if not self._exiger_admin():
            return
        cible = self._demander_membre("Révoquer un accès", "Membre à retirer")
        if cible is None:
            return
        if not messagebox.askyesno(
                "Confirmer",
                f"Retirer l'accès de « {cible} » à « {nom} » ?",
                parent=self):
            return

        def action():
            if cible not in self.session.droits(nom)["lecteurs"]:
                raise ValueError(f"« {cible} » n'a pas accès à « {nom} » : rien à révoquer")
            return self.session.revoquer(nom, cible)

        self._essayer(action, f"{cible} n'a plus accès à {nom}")

    def deconnecter(self):
        self.session.deconnecter()
        self.ecran_connexion()

    # ---------- administration ----------

    def administration(self):
        if not self._exiger_admin():
            return
        fenetre = tk.Toplevel(self)
        fenetre.title("Administration")
        fenetre.configure(bg=COULEURS["fond"])
        fenetre.transient(self)
        cadre = ttk.Frame(fenetre, style="TFrame", padding=24)
        cadre.pack(fill="both", expand=True)
        ttk.Label(cadre, text="Administration", style="Titre2.TLabel").pack(anchor="w", pady=(0, 12))
        boutons = [
            ("Créer un membre", self._admin_creer_membre, "Primaire"),
            ("Voir les administrateurs", self._admin_voir_admins, "Secondaire"),
            ("Nommer un administrateur", self._admin_nommer, "Secondaire"),
            ("Retirer un administrateur", self._admin_retirer, "Danger"),
            ("Vérifier le journal", self._admin_verifier_journal, "Secondaire"),
            ("Donner accès au journal", self._admin_accorder_journal, "Secondaire"),
        ]
        for libelle, commande, couleur in boutons:
            ttk.Button(cadre, text=libelle, style=f"{couleur}.TButton", command=commande, width=32).pack(
                fill="x", pady=4)
        ttk.Button(cadre, text="Fermer", style="Neutre.TButton", command=fenetre.destroy).pack(
            fill="x", pady=(14, 0))

    def _admin_creer_membre(self):
        v = Formulaire(self, "Créer un membre", [
            ("identifiant", "Identifiant du nouveau membre", "texte"),
            ("mdp", "Mot de passe", "mdp"),
            ("confirme", "Confirmer le mot de passe", "mdp"),
        ]).resultat
        if v is None:
            return
        if not v["identifiant"]:
            messagebox.showerror("Identifiant manquant", "Entrez un identifiant.", parent=self)
            return
        if not v["mdp"]:
            messagebox.showerror("Mot de passe vide", "Le mot de passe ne peut pas être vide.", parent=self)
            return
        if v["mdp"] != v["confirme"]:
            messagebox.showerror("Mots de passe différents", "Les deux mots de passe ne correspondent pas.",
                                 parent=self)
            return
        identifiant = v["identifiant"]
        self._essayer(lambda: self.session.ajouter_membre(identifiant, v["mdp"].encode("utf-8")),
                      f"Membre créé : {identifiant}", rafraichir=False)

    def _admin_voir_admins(self):
        admins = self._essayer(self.session.administrateurs, rafraichir=False)
        if admins is not None:
            messagebox.showinfo("Administrateurs", "\n".join(admins) or "(aucun)", parent=self)

    def _admin_nommer(self):
        m = self._demander_membre("Nommer un administrateur", "Membre à nommer")
        if m:
            self._essayer(lambda: self.session.ajouter_admin(m), f"{m} est administrateur", rafraichir=False)

    def _admin_retirer(self):
        m = self._demander_membre("Retirer un administrateur", "Membre à retirer du statut")
        if m:
            self._essayer(lambda: self.session.retirer_admin(m), f"{m} n'est plus administrateur",
                          rafraichir=False)

    def _admin_verifier_journal(self):
        n = self._essayer(self.session.verifier_journal, rafraichir=False)
        if n is not None:
            messagebox.showinfo("Journal", f"journal intact : {n} entrée(s)", parent=self)

    def _admin_accorder_journal(self):
        m = self._demander_membre("Donner accès au journal", "Membre qui recevra la clé du journal")
        if m:
            self._essayer(lambda: self.session.accorder_journal(m), f"clé du journal accordée à {m}",
                          rafraichir=False)


def main():
    Application().mainloop()


if __name__ == "__main__":
    main()