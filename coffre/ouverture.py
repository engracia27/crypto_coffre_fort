"""Ouverture d'une copie déchiffrée d'un fichier du coffre, dans un dossier temporaire.

Utilisé par la CLI et par la GUI. La copie est effacée quand l'utilisateur le demande.
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path


def creer_copie(nom, donnees):
    """Écrit le fichier déchiffré dans un dossier temporaire. Renvoie (dossier, chemin)."""
    dossier = Path(tempfile.mkdtemp(prefix="coffre_"))
    chemin = dossier / nom
    chemin.write_bytes(donnees)
    return dossier, chemin


def ouvrir_avec_appli(chemin):
    """Ouvre le fichier avec le logiciel associé à son extension."""
    if sys.platform.startswith("win"):
        os.startfile(chemin)
    elif sys.platform == "darwin":
        subprocess.run(["open", str(chemin)], check=False)
    else:
        subprocess.run(["xdg-open", str(chemin)], check=False)


def effacer_copie(dossier, chemin):
    """Supprime la copie et son dossier temporaire. Ne lève pas d'erreur si c'est déjà fait."""
    try:
        chemin.unlink()
    except OSError:
        pass
    try:
        dossier.rmdir()
    except OSError:
        pass