# Azure Secure Foundation Quick Scan (sfscan)

[English](README.md) | [Liste des vérifications](CHECKS.md) | [Exemple de rapport](samples/sfscan-report-contoso-fr.html) | [Statistiques d'utilisation](metrics/DASHBOARD.md)

**Un analyseur de posture Azure en lecture seule qui répond à une seule question en deux minutes :
« Quelles sont les choses les plus critiques à corriger dans mon environnement Azure, et où? »**

Collez une seule ligne dans Azure Cloud Shell. sfscan lit tous les abonnements auxquels vous avez accès
avec Azure Resource Graph, évalue vos fondations de sécurité et de gouvernance, puis télécharge :

1. Un **tableau de bord HTML** soigné et autonome (fonctionne hors ligne, FR/EN, thème clair ou sombre, s'imprime en PDF propre).
2. Un **CSV de tous les constats**, prêt pour Excel ou Power BI.

![Exemple de rapport](docs/screenshot.png)

*Exemple produit à partir de données fictives (Contoso). Aucune donnée réelle de locataire n'est stockée dans ce dépôt.*

---

## Lancer l'analyse

Ouvrez [Azure Cloud Shell](https://shell.azure.com) (Bash ou PowerShell) et collez :

```bash
curl -sSL https://github.com/babson44/azure-secure-foundation-scan/releases/download/v1.0.0/sfscan.py | python3 - --lang fr
```

Rapport en français, limité à un groupe d'administration :

```bash
curl -sSL https://github.com/babson44/azure-secure-foundation-scan/releases/download/v1.0.0/sfscan.py | python3 - --lang fr --mg <idGroupeAdministration>
```

Adresse de rechange (même fichier, servi à partir de l'étiquette de version) :

```bash
curl -sSL https://raw.githubusercontent.com/babson44/azure-secure-foundation-scan/v1.0.0/sfscan.py | python3 - --lang fr
```

À la fin de l'analyse, Cloud Shell télécharge le rapport HTML et le CSV des constats dans votre navigateur.
Si votre navigateur bloque le téléchargement, utilisez **Gérer les fichiers > Télécharger** et entrez le chemin
affiché à la fin de l'analyse.

**Hors de Cloud Shell** (Windows, macOS, Linux) : il vous faut Python 3.8 ou plus et Azure CLI, connecté avec
`az login`. Téléchargez `sfscan.py` puis lancez `python3 sfscan.py --lang fr` (ou `python sfscan.py --lang fr`
sous Windows). Le rapport s'ouvre dans votre navigateur par défaut.

### Options

| Option | Effet |
|---|---|
| `--subscriptions id1,id2` | Analyse seulement ces abonnements. |
| `--mg <idGroupeAdministration>` | Analyse tous les abonnements sous ce groupe d'administration. |
| `--lang en\|fr` | Langue du rapport et du CSV. Par défaut `en`. Le HTML offre aussi une bascule FR/EN en direct. |
| `--out <dossier>` | Dossier de sortie. Par défaut `~/clouddrive/sfscan/` s'il existe (persiste dans Cloud Shell), sinon `~/sfscan/`. |
| `--redact` | Masque les noms, ID, adresses IP, locataire et compte pour partager le rapport en toute sécurité. |
| `--no-download` | Ne télécharge pas (Cloud Shell) et n'ouvre pas (ailleurs) le rapport. |
| `--skip <catégorie,...>` | Ignore des catégories : `defender, policy, network, resilience, lifecycle, cost, identity, advisor`. |
| `--max-findings-per-check N` | Nombre de constats par vérification intégrés au HTML. Par défaut 500. Voir la note plus bas. |
| `--required-tags owner,environment,costcenter` | Étiquettes que chaque groupe de ressources devrait porter. |
| `--debug` | Diagnostics détaillés sur stderr. |
| `--version`, `--help` | Version et aide. |

`--max-findings-per-check` limite seulement les lignes intégrées au HTML, pour que les très gros locataires
obtiennent un rapport rapide et léger. Le CSV, le JSON brut, tous les décomptes et tous les scores utilisent
toujours l'ensemble des constats.

---

## Ce qui est vérifié

44 vérifications réparties en 7 catégories, plus les recommandations Azure Advisor à impact élevé en sécurité
et en fiabilité (sans doublons). Liste complète avec gravités, requêtes et liens Microsoft Learn :
**[CHECKS.md](CHECKS.md)** (en anglais).

| # | Catégorie | Exemples |
|---|---|---|
| 1 | Couverture Defender for Cloud | Plans au niveau gratuit, degré de sécurisation, recommandations non conformes, ressources sans plan |
| 2 | Stratégies et gouvernance | Attribution du référentiel de sécurité cloud Microsoft et de NIST SP 800-53 Rév. 5, mode DoNotEnforce, stratégies les plus non conformes, étiquettes manquantes |
| 3 | Exposition réseau | NSG ouverts à Internet sur 22/3389/445/1433/..., IP publiques sur les cartes réseau de VM, sous-réseaux sans NSG, points de terminaison PaaS publics, Bastion payé mais inutilisé |
| 4 | Résilience | VM sans Sauvegarde Azure, suppression réversible et immuabilité des coffres, aucune alerte Service Health, VM de production sans zone ni groupe à haute disponibilité |
| 5 | Cycle de vie et fin de support | Windows Server 2012/2012 R2/2016, SQL Server 2014/2016, tailles de VM retirées, avis de retrait d'Advisor |
| 6 | Gaspillage et ressources orphelines | Disques non attachés, IP publiques inutilisées, cartes réseau orphelines, VM arrêtées mais non libérées, vieux instantanés, plans et groupes de ressources vides, économies Advisor |
| 7 | Identité et accès (allégé) | Plus de 3 propriétaires directs, Propriétaire ou Contributeur au niveau d'un groupe d'administration ou de la racine, principaux de service Propriétaires |

### Ce que l'outil ne fait pas

- Il **ne modifie rien**. Aucune création, mise à jour, suppression, attribution, inscription ni activation. Jamais.
- C'est une analyse ponctuelle fondée sur la configuration, **pas un audit de sécurité complet ni un test d'intrusion**.
- Il lit seulement le plan de contrôle Azure. Il ne se connecte pas aux VM, ne lit pas les données des comptes de
  stockage ou des bases de données et n'inspecte pas le trafic.
- Il ne lit pas Microsoft Entra ID (Microsoft Graph). Les vérifications qui en ont besoin, comme distinguer les
  utilisateurs invités, sont indiquées **Non évaluées** avec la raison.

---

## Autorisations

| Rôle | Requis? | Pourquoi |
|---|---|---|
| **Lecteur** sur les abonnements ou le groupe d'administration | Oui | Lit les ressources, les stratégies, les attributions de rôle et Advisor avec Resource Graph. |
| **Lecteur Sécurité** | Facultatif | Permet d'obtenir les données Defender for Cloud quand le rôle Lecteur seul ne les retourne pas. |

Si une vérification ne peut pas s'exécuter (autorisation manquante, fournisseur non inscrit, données non retournées),
sfscan l'indique **Non évaluée** avec la raison, poursuit l'analyse et la liste dans le rapport. Une vérification
en échec n'arrête jamais l'analyse.

---

## Confidentialité et sécurité

- **Lecture seule par conception.** Chaque appel Azure passe par une seule fonction `run_az()` avec une liste
  d'autorisation : `az account show`, `az rest --method get` sur Azure Resource Manager, et
  `az rest --method post` **uniquement** vers le point de terminaison de requêtes Resource Graph (une requête est un
  POST, mais elle ne fait que lire). Tout le reste déclenche une erreur. Un test unitaire fait échouer la compilation
  si le code source contient un verbe d'écriture.
- **Aucune donnée ne quitte votre locataire.** Pas de télémétrie, pas d'analytique, aucun appel ailleurs qu'Azure
  Resource Manager et Resource Graph, avec votre propre session `az`.
- **Aucun CDN.** Le HTML intègre tout le CSS, le JavaScript et les graphiques. Il fonctionne hors ligne. Les seuls
  liens qu'il contient pointent vers learn.microsoft.com.
- **Bibliothèque standard seulement.** `sfscan.py` est un seul fichier qui n'utilise que la bibliothèque standard
  de Python. Il ne lit jamais stdin, donc on peut le lancer directement à partir de `curl`.
- **Aucune extension installée.** sfscan interroge Resource Graph avec `az rest` plutôt qu'avec `az graph query`.
  On évite ainsi d'installer l'extension `resource-graph` et les limites de longueur de ligne de commande quand on
  passe jusqu'à 1 000 ID d'abonnement par requête.
- **Partageable.** Utilisez `--redact` pour masquer les noms, ID et adresses IP avant d'envoyer un rapport à
  l'extérieur de votre équipe.

### Vérifier le fichier avant de l'exécuter

Chaque version publie `sfscan.py` et `sfscan.py.sha256`. Pour vérifier votre copie :

```bash
curl -sSLO https://github.com/babson44/azure-secure-foundation-scan/releases/download/v1.0.0/sfscan.py
curl -sSLO https://github.com/babson44/azure-secure-foundation-scan/releases/download/v1.0.0/sfscan.py.sha256
sha256sum -c sfscan.py.sha256
python3 sfscan.py --lang fr
```

| Version | SHA256 de `sfscan.py` |
|---|---|
| v1.0.0 | `d97b6df018ab024bedf75c7b51f72e60f06b4ec6d75dd6891395490785038bc2` |

---

## Le rapport

- **En-tête** : locataire, date de l'analyse, portée, abonnements, ressources, durée, version, badge lecture seule,
  bascules FR/EN et clair/sombre.
- **Bandeau principal** : jauge animée du score de posture et cartes d'indicateurs (critiques, élevés, couverture
  Defender, VM non protégées, ports d'administration exposés à Internet, serveurs en fin de support, gaspillage annuel estimé).
- **À corriger en premier** : les 10 correctifs prioritaires. Les constats identiques sont regroupés en un seul
  correctif qui indique « touche N ressources dans M abonnements ».
- **Tuiles de catégorie** avec anneau de score. Cliquez sur une tuile pour filtrer le tableau des constats.
- **Graphiques** en SVG pur : anneau par gravité, constats par catégorie, carte de chaleur abonnement par catégorie,
  couverture des plans Defender.
- **Explorateur de constats** : recherche, tri, filtres, lignes extensibles, pagination et bouton
  **Télécharger le CSV** de la vue filtrée.
- **Vue par abonnement**, liste **Non évaluées** et pied de page avec la méthodologie, le calcul du score et les autorisations.
- **Imprimer / PDF** donne une version de direction propre de 2 à 4 pages.

### Fichiers produits

| Fichier | Contenu |
|---|---|
| `sfscan-report-<locataire>-<aaaaMMjj-HHmm>.html` | Le tableau de bord. |
| `sfscan-findings-<locataire>-<aaaaMMjj-HHmm>.csv` | Une ligne par constat (UTF-8 avec BOM pour que les accents s'ouvrent bien dans Excel). |
| `sfscan-summary-<locataire>-<aaaaMMjj-HHmm>.csv` | Scores et décomptes par abonnement et par catégorie. |
| `sfscan-raw-<locataire>-<aaaaMMjj-HHmm>.json` | Toutes les données, pour Power BI ou vos propres outils. |

Colonnes du CSV des constats : `ScanDate, TenantId, SubscriptionName, SubscriptionId, ResourceGroup, ResourceName,
ResourceType, Location, Category, CheckId, Severity, Title, Detail, Remediation, Effort, LearnUrl, Source, Tags`.

---

## Calcul du score

Poids par gravité : Critique 10, Élevée 5, Moyenne 2, Faible 0,5, Info 0.

Pour chaque vérification évaluée :

- `s*` est le constat le plus grave (Info ignoré), `A` le nombre de ressources touchées, `R` les ressources dans la portée.
- `pénalité = min(3 x w(s*), w(s*) x (1 + 20 x A / R))`
- `plafond = 3 x w(la pire entre la gravité déclarée de la vérification et s*)`

`score = arrondi(100 x (1 - somme(pénalités) / somme(plafonds)))`, de 0 à 100. Les scores par catégorie utilisent
la même formule sur les vérifications de la catégorie. Les vérifications non évaluées sont exclues des deux sommes.

Le plafond par vérification empêche une seule vérification très bruyante de ramener le score à zéro, et la division
par le nombre de ressources rend comparables les petits et les grands locataires. 75 et plus : vert; de 50 à 74 :
orange; moins de 50 : rouge.

Les **10 correctifs prioritaires** sont classés par gravité, puis par rayon d'impact (ressources touchées), puis
par effort (gains rapides en premier).

---

## Performance

- Une seule requête Resource Graph par vérification pour tout le locataire, pas une boucle sur les abonnements.
- Pages de 1 000 lignes avec jetons de continuation, abonnements par lots de 1 000.
- Nouvelles tentatives sur les erreurs 429 et 5xx avec délai exponentiel et aléatoire, et délai d'expiration par requête.
- Jusqu'à 4 vérifications en parallèle.
- Progression en direct : compteur d'étapes, indicateur d'activité, barre de progression, temps restant estimé et
  signal de vie au moins toutes les 15 secondes. Ctrl+C arrête proprement et conserve les résultats partiels.

Objectif : moins de 3 minutes pour 50 abonnements et 20 000 ressources.

---

## FAQ

**Est-ce que l'outil modifie quoi que ce soit dans mon environnement?**
Non. Il ne fait que lire. Voir [Confidentialité et sécurité](#confidentialité-et-sécurité).

**Est-ce qu'il envoie mes données quelque part?**
Non. Les fichiers produits restent dans le stockage de votre Cloud Shell ou dans votre dossier local.

**Pourquoi une vérification est-elle « Non évaluée »?**
Les données n'étaient pas accessibles à votre compte (autorisation, fournisseur non inscrit, ou le service n'a rien
retourné). Le rapport affiche la raison exacte. Par exemple, certains locataires ne retournent aucune donnée de plan
Defender par Resource Graph; sfscan indique alors l'état des plans comme non évalué plutôt que de supposer qu'ils
sont désactivés.

**Pourquoi mon nombre de constats diffère-t-il de celui de Defender for Cloud?**
sfscan regroupe chaque recommandation Defender par abonnement et rassemble les vulnérabilités de paquets des images
de conteneur en un seul constat par registre, pour que le rapport reste lisible.

**Puis-je analyser seulement certains abonnements?**
Oui : `--subscriptions id1,id2` ou `--mg <idGroupeAdministration>`.

---

## Statistiques d'utilisation

Des instantanés quotidiens du trafic GitHub de ce dépôt (vues, clonages, téléchargements de versions) sont conservés
dans [`metrics/`](metrics/README.md), avec un résumé dans [`metrics/DASHBOARD.md`](metrics/DASHBOARD.md).
Ce sont les chiffres que GitHub recueille déjà pour les propriétaires de dépôts. Rien n'est recueilli auprès des
personnes qui lancent l'analyse.

---

## Développement

```bash
python -m venv .venv
. .venv/bin/activate            # Windows : .venv\Scripts\activate
pip install -r requirements-dev.txt
ruff check .
pytest
python tools/gen_checks_md.py --check   # CHECKS.md correspond au registre
python tools/build_samples.py           # reconstruit samples/ à partir des données Contoso
```

- Ajouter une vérification : une entrée dans le registre `CHECKS` de `sfscan.py`, une fonction `@builder`, des
  lignes fictives dans `tools/gen_contoso_fixture.py` et un décompte attendu dans `tests/test_checks.py`.
  Régénérez ensuite `CHECKS.md`.
- `tools/validate_kql.py` exécute chaque requête avec `| take 1` sur votre propre locataire (lecture seule) pour
  confirmer que Resource Graph l'accepte.
- Versions : poussez une étiquette `vX.Y.Z`. Le flux de publication joint `sfscan.py` et `sfscan.py.sha256`.

## Licence

[MIT](LICENSE). Ce n'est pas un produit officiel de Microsoft. Fourni tel quel, sans garantie.
