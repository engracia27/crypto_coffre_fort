# Coffre-fort de fichiers partagé

Projet de cryptographie (Master 2 ECE Paris), réalisé en binôme.

Un coffre-fort en Python pour partager des fichiers chiffrés entre membres. Chaque fichier est chiffré avec AES-256-GCM, chaque version est signée, et les droits (lecture, édition, administration) sont vérifiés à chaque accès. Le projet ne dépend que de la bibliothèque `cryptography`.

## Fonctionnalités

- Création du coffre et du premier administrateur au premier lancement.
- Création de membres par un administrateur. Chaque membre reçoit une paire de clés RSA pour le chiffrement et une paire pour la signature.
- Publication de fichiers : tout membre connecté peut créer un fichier et en devient propriétaire.
- Partage en lecture, ou en lecture et édition, par le propriétaire ou un administrateur.
- Révocation : toutes les versions sont réchiffrées pour les membres restants. L'historique est conservé.
- Historique des versions et téléchargement d'une version précise.
- Gestion des administrateurs, avec une liste signée et historisée.
- Journal des actions protégé par HMAC-SHA-256.
- Deux interfaces : une CLI en menus numérotés, et une interface graphique tkinter.

## Installation

Sous Windows (PowerShell), depuis le dossier du projet :

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Si PowerShell refuse d'activer l'environnement :

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
```

Sous Linux ou macOS :

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Lancer l'application

Interface en ligne de commande (menus numérotés) :

```powershell
python -m coffre.cli
```

Interface graphique :

```powershell
python -m coffre.gui
```

Au premier lancement, l'application demande l'identifiant et le mot de passe de l'administrateur, puis connecte cet administrateur.

Dans la CLI, on choisit une option en tapant son numéro. Pour annuler une action en cours, tape `annuler` (ou laisse la réponse vide quand elle est obligatoire). Le menu Administration reste ouvert jusqu'à `0`.

## Rôles et droits

| Rôle | Ce qu'il peut faire |
|---|---|
| Administrateur | Crée les membres, nomme ou retire des administrateurs, accorde ou retire des droits sur tout fichier, lit tous les fichiers. |
| Propriétaire | Créateur d'un fichier. Accorde la lecture ou l'édition sur son fichier. Ne peut pas être révoqué. |
| Éditeur | Publie de nouvelles versions d'un fichier. Ne peut pas accorder de droits. |
| Lecteur | Lit le fichier, rien de plus. |

Seul un administrateur peut révoquer un membre.

## Fichiers créés par l'application

L'application crée deux dossiers à la racine du projet :

- `shared/` : fichiers chiffrés, clés publiques, liste signée des administrateurs, journal. Ce dossier ne contient aucun secret en clair.
- `keys/` : clés privées des membres, protégées par leur mot de passe. **Ne jamais partager ce dossier.**

Ces deux dossiers sont ignorés par Git. Pour repartir de zéro :

```powershell
Remove-Item -Recurse -Force shared, keys -ErrorAction SilentlyContinue
```

## Tests

```powershell
python -m pytest -q
```

Pour le détail de chaque test : `python -m pytest -v`.

Les tests couvrent la cryptographie, le trousseau des membres, le journal, les rôles, les fichiers et leurs droits, la session, et la CLI (réponses saisies simulées). L'interface graphique n'a pas de tests automatiques.

## Structure

```
coffre/
  crypto.py      primitives : AES-GCM, RSA-OAEP, RSA-PSS, HMAC, scrypt
  keystore.py    création des membres, protection des clés privées
  roles.py       liste signée et historisée des administrateurs
  vault.py       fichiers, versions, droits, révocation
  journal.py     journal des actions, chaîné par HMAC
  session.py     membre connecté, point d'entrée commun à la CLI et à la GUI
  cli.py         interface en menus numérotés
  gui.py         interface graphique tkinter
tests/           tests automatiques de chaque module
requirements.txt dépendances (cryptography, pytest)
```

## Limites connues

- Les clés publiques ne sont pas signées : leurs empreintes doivent être vérifiées par un autre canal.
- Un retour à une ancienne version (rollback) n'est pas détecté.
- Un administrateur peut lire tous les fichiers.
- Les noms de fichiers, les identifiants des membres et le nombre de versions sont visibles dans `shared/`.
- Un membre révoqué garde les copies qu'il a déjà téléchargées.
- Si un mot de passe est oublié, la clé privée correspondante ne peut pas être récupérée.
- Le changement de mot de passe n'est pas implémenté.

Le README ne contient aucun secret. Ne commite jamais les dossiers `keys/` ou `shared/`, ni de fichier `.pem`.
