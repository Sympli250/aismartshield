# AI Smart Shield

Pare-feu de données pour les modèles d'IA. AI Smart Shield est un proxy placé
devant LiteLLM ou toute API compatible OpenAI : il repère les données
sensibles dans chaque requête et applique la politique de votre organisation
avant que la donnée ne parte chez un fournisseur.

*A data loss prevention proxy for LLM APIs, French identifiers first. It sits
in front of LiteLLM or any OpenAI-compatible endpoint, as a single Go binary.*

- **Conçu pour la France** : NIR, SIREN, SIRET, TVA, IBAN et cartes sont
  validés par leur clé de contrôle, y compris écrits avec des espaces.
- **Rapide** : 0,2 à 0,3 ms pour analyser une requête de 20 000 caractères.
- **Simple** : un binaire, un fichier de politique. La base de données est
  facultative.
- **Prudent** : par défaut il observe et journalise, sans rien modifier.
- **Discret** : une requête sans donnée sensible est relayée à l'octet près.

## Ce que fait le proxy

| Action | Effet |
|---|---|
| `log` | La requête passe, l'événement est journalisé. |
| `mask` | La valeur est remplacée pour de bon : `[SECRET MASQUÉ]`. |
| `pseudonymize` | La valeur devient un jeton (`[EMAIL_1]`) ; la vraie valeur est remise dans la réponse, streaming compris. |
| `route` | La requête est envoyée vers un modèle souverain à la place du modèle demandé. |
| `block` | La requête est refusée avec un message qui dit quoi retirer. |

Chaque catégorie a son action, qui peut dépendre de la zone d'hébergement du
modèle visé : par exemple journaliser un IBAN envoyé à un modèle européen et
le pseudonymiser ailleurs.

| Catégorie | Ce qui est détecté | Validation |
|---|---|---|
| `NIR` | Numéro de sécurité sociale, Corse comprise | Clé modulo 97 |
| `CARTE_BANCAIRE` | Cartes à 16 chiffres, American Express | Luhn |
| `IBAN` | IBAN de 37 pays | Clé modulo 97 |
| `SIREN`, `SIRET` | Numéros d'entreprise | Luhn et mot de contexte (SIRET, RCS, Kbis…) |
| `TVA` | TVA intracommunautaire française | Clé de TVA |
| `EMAIL` | Adresses e-mail | Format |
| `TELEPHONE` | Numéros français et internationaux (`+…`) | Format |
| `SECRET` | Clés d'API, jetons JWT, clés privées PEM, mots de passe dans une URL ou une configuration | Préfixe, entropie |
| `DICTIONNAIRE` | Vos termes : noms de projet, mentions de confidentialité | Exacte, sans tenir compte de la casse |

## Deux modes

| Mode | Ce que fait le proxy |
|---|---|
| `audit` (par défaut) | Il évalue la politique et journalise ce qu'elle ferait. La requête est toujours relayée telle quelle : rien n'est bloqué, masqué ni rerouté. |
| `enforce` | Il applique la politique. |

Commencez en `audit` : le journal montre ce que chaque règle aurait fait
(`"action":"block","enforced":false`), ce qui permet de régler la politique
avant de l'appliquer. Le mode se change dans le fichier (`mode: enforce`) ou
par la variable `AISS_MODE`.

## Console d'administration

![Console d'AI Smart Shield](docs/console.png)

Une console web est embarquée dans le binaire. Elle démarre quand la variable
`AISS_ADMIN_KEY` contient sa clé (16 caractères au moins), sur un port à
elle (`:4101`), distinct de celui du proxy.

- **Tableau de bord** : latence ajoutée, appels, détections par catégorie, ce
  que la politique ferait, processeur et mémoire du proxy, état du journal,
  utilisateurs et modèles les plus actifs. Périodes de 5 minutes, 1 heure ou
  24 heures.
- **Journal** en direct, avec filtres, et le détail de chaque appel : durées
  et détections.
- **Politique** : la matrice des règles par catégorie et par zone, en lecture
  seule.
- **Testeur** : collez un texte, voyez ce qui est détecté et ce que la
  politique en ferait. Le texte n'est ni journalisé ni conservé.

La console ne montre jamais une valeur détectée, un terme du dictionnaire ni
une clé. Ses chiffres sont gardés en mémoire : ils repartent de zéro au
redémarrage, et le journal en direct garde les 5 000 derniers événements.
Elle parle en HTTP : ne publiez pas son port, passez par un tunnel SSH ou un
proxy inverse en HTTPS (voir [`docs/INTEGRATION.md`](docs/INTEGRATION.md)).

## Démarrage

Il faut Go 1.27 ou plus récent (voir `go.mod`).

```bash
git clone https://github.com/Sympli250/aismartshield
cd aismartshield
cp policy.example.yaml policy.yaml      # puis réglez « upstream »
go run ./cmd/aismartshield policy.yaml
```

Pointez ensuite vos clients vers `http://localhost:4100/v1` au lieu de
l'adresse de LiteLLM. La clé d'API est transmise sans modification.

```bash
curl http://localhost:4100/v1/chat/completions \
  -H "Authorization: Bearer $CLE" -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o","messages":[{"role":"user","content":"Ma carte : 4111 1111 1111 1111"}]}'
```

```json
{"error":{"code":"dlp_blocked","type":"invalid_request_error","param":null,
  "message":"Message bloqué par AI Smart Shield. Il contient des données qui ne doivent pas être envoyées à ce modèle : carte bancaire (1). Retirez-les puis renvoyez votre message.",
  "detections":[{"type":"CARTE_BANCAIRE","count":1}]}}
```

Avec Docker : [`docs/INTEGRATION.md`](docs/INTEGRATION.md) décrit la mise en
place devant une LiteLLM, pas à pas, avec retour arrière.

## Politique

Tout se règle dans un fichier YAML, commenté dans
[`policy.example.yaml`](policy.example.yaml).

```yaml
upstream: "http://litellm:4000"
zones:
  - zone: ue
    models: ["mistral-*"]
default_zone: hors_ue
sovereign_model: "mistral-large-latest"
policies:
  default:
    rules:
      SECRET: mask
      NIR: block
      CARTE_BANCAIRE: block
      IBAN: { ue: log, default: pseudonymize }
      EMAIL: { ue: log, default: pseudonymize }
      DICTIONNAIRE: block
    dictionary: ["Diffusion restreinte"]
```

Une catégorie sans règle est journalisée. Plusieurs politiques peuvent
coexister : l'en-tête `X-AISS-Instance` choisit celle de l'appelant, et son
service de modèles s'il en a un à lui.

| Variable | Rôle |
|---|---|
| `AISS_CONFIG` | Chemin du fichier de politique (`policy.yaml` par défaut) |
| `AISS_LISTEN` | Adresse d'écoute (`:4100` par défaut) |
| `AISS_UPSTREAM` | Service de modèles, remplace `upstream` |
| `AISS_MODE` | `audit` ou `enforce`, remplace `mode` |
| `AISS_HMAC_KEY` | Clé des empreintes du journal |
| `AISS_ADMIN_KEY` | Clé de la console d'administration ; sans elle, la console ne démarre pas |
| `AISS_CONSOLE_LISTEN` | Adresse d'écoute de la console (`:4101` par défaut) |
| `AISS_MONGO_URI` | Si elle est définie, le journal est aussi écrit dans MongoDB |

## Fonctionnement

**Ce qui est analysé.** Tout corps de requête qui se lit comme du JSON, sur
toutes les routes, quel que soit l'en-tête `Content-Type` : chaque chaîne du
document est analysée. Trois exceptions : un identifiant (`id`,
`tool_call_id`, `model`…) quand sa valeur tient en un mot, un fichier en
base64, et les champs de premier niveau qui décrivent l'appelant au service
de modèles (`user`, `metadata`, `safety_identifier`, `prompt_cache_key`) :
les réécrire casserait le suivi des requêtes par utilisateur. Aucun champ
n'est ignoré sur son seul nom : une phrase placée sous `id` ou `data` est
analysée. Les routes de modèles
(`/chat/completions`, `/completions`, `/embeddings`, `/images/generations`,
`/responses`, `/messages`) sont reconnues même avec une barre oblique finale
ou un chemin encodé. Sur ces routes, un corps illisible suit le mode d'échec
(`fail_mode`) ; sur les autres routes (envoi de fichiers, audio), il est
relayé au fil de l'eau, quelle que soit sa taille, et noté `unanalyzed` dans
le journal.

**Règles et routage.** Chaque détection reçoit l'action de sa catégorie dans
la zone du modèle demandé. Si une détection demande `route`, la requête part
vers le modèle souverain et chaque détection reçoit l'action la plus stricte
entre les deux zones : un routage ne relâche jamais une autre règle. `route`
devient `block` sur les embeddings et les images. Une règle qui cite des
zones sans la zone visée ni `default` applique l'action la plus stricte
qu'elle cite. Deux détections qui se chevauchent sont départagées par la
sévérité de leur action. Chaque valeur est comptée une fois, sous l'action
appliquée.

**Pseudonymisation sans état.** Les jetons sont numérotés dans l'ordre
d'apparition. Comme chaque requête contient toute la conversation, la même
valeur reçoit le même jeton à chaque tour, et le proxy ne garde rien en
mémoire entre deux requêtes. Plusieurs répliques fonctionnent sans partage.

**Restitution.** Les jetons sont remis dans toutes les réponses : JSON
(arguments d'outils compris, réencodés pour rester valides), texte brut et
streaming. Dans un flux de chat, seule la fin d'un texte qui peut être le
début d'un jeton (`[EMA`) attend l'événement suivant ; dans les flux des API
`/responses` et `/messages`, un jeton coupé entre deux événements n'est pas
recollé.

**Réponses.** Deux en-têtes disent ce qui a été fait : `X-AISS-Actions`
(par exemple `mask,pseudonymize`) et `X-AISS-Routed-Model`.

**Journal.** Chaque appel écrit un événement `request` avec ses durées, et
chaque catégorie détectée un événement `detection`. Jamais la valeur ni le
texte : une empreinte est un HMAC-SHA256 tronqué, utile pour compter les
répétitions, inutilisable sans la clé. Le champ `req` relie les événements
d'un même appel.

```json
{"ts":"2026-12-08T20:54:36.612Z","event":"detection","req":"b9600c2303df6f28","model":"gpt-4o","route":"/v1/chat/completions","mode":"audit","type":"CARTE_BANCAIRE","count":1,"action":"block","enforced":false,"fingerprints":["6b10ea57bf7f633c"]}
{"ts":"2026-12-08T20:54:37.845Z","event":"request","req":"b9600c2303df6f28","model":"gpt-4o","route":"/v1/chat/completions","mode":"audit","status":200,"stream":true,"analyzed":true,"detections":1,"bytes_in":20480,"analyze_ms":0.231,"restore_ms":0,"added_ms":0.231,"upstream_ms":412.5,"total_ms":1233.1}
```

| Durée | Ce qu'elle mesure |
|---|---|
| `analyze_ms` | Lecture de la requête : décodage, détection, réécriture |
| `restore_ms` | Remise des valeurs d'origine dans la réponse |
| `added_ms` | `analyze_ms` + `restore_ms` : ce que le proxy ajoute à l'appel |
| `upstream_ms` | Attente du premier octet de la réponse du service de modèles |
| `total_ms` | Durée de l'appel entier, flux compris |

Les événements sont gardés en mémoire et écrits par lots (toutes les
2 secondes ou tous les 500 événements) : une requête n'attend jamais un
disque ni une base. Ils vont sur la sortie standard en lignes JSON, et dans
MongoDB si `AISS_MONGO_URI` est définie (base `aismartshield`, collection
`dlp_events`, expiration après 365 jours, réglables dans `journal:`). Si la
base ne répond pas, les événements attendent en mémoire et sont renvoyés ;
au-delà de 50 000, les plus anciens sont abandonnés et comptés dans
`aiss_events_dropped_total`.

**Supervision.** `/health` et `/metrics` (format Prometheus).

**En cas d'échec de l'analyse**, `fail_mode: closed` refuse la requête ;
`open` la transmet et le note. En mode `audit`, rien n'est jamais refusé.

## Mesures

```bash
go test ./...                              # tests et corpus français
go test ./internal/... -run xxx -bench .   # vitesse
```

| Mesure | Résultat |
|---|---|
| Détection seule, texte de 20 000 caractères | 0,17 ms |
| Analyse d'une requête de 20 000 caractères sans donnée sensible | 0,25 ms |
| La même avec pseudonymisation et réécriture | 0,28 ms |
| Corpus français (93 phrases, 70 valeurs, 25 pièges) | rappel 100 %, précision 100 % |

Mesures prises sur un poste de développement, sur un seul cœur. Le corpus est
dans [`testdata/corpus_fr.jsonl`](testdata/corpus_fr.jsonl) : il est encore
petit, et ses résultats ne valent que pour lui. Ajoutez-y vos cas.

## Limites de cette version

- Les noms de personnes, les adresses postales et les données de santé ne
  sont pas détectés : il faut pour cela un modèle de reconnaissance
  d'entités, prévu comme service séparé.
- Les réponses des modèles ne sont pas analysées.
- Les images et les fichiers joints ne sont pas analysés, ni les requêtes
  `multipart` (`/v1/images/edits`).
- Carte d'identité, passeport, permis, numéro fiscal, BIC et RIB ne sont pas
  détectés.
- Les termes du dictionnaire ignorent la casse des lettres sans accent
  seulement.
- Pas encore de demande de confirmation à l'utilisateur, ni d'API
  d'administration. La console est en lecture seule : la politique se
  modifie dans le fichier.
- La console lit la mémoire du proxy, pas la base : pas d'historique au-delà
  de 24 heures ni après un redémarrage, et une seule clé pour tous les
  administrateurs.
- L'écriture dans MongoDB n'a pas encore été éprouvée en production.
- L'en-tête `X-AISS-User` est cru tel quel, et `X-AISS-Instance` aussi pour
  une instance sans clé : déclarez `key_env` sur chaque instance (la clé est
  alors exigée dans `X-AISS-Instance-Key` et retirée avant le relais), et
  n'exposez le proxy qu'à des appelants de confiance.

Un pare-feu de données réduit les fuites accidentelles. Il n'arrête pas une
personne décidée à contourner la détection.

## Contribuer

Les cas mal détectés sont les contributions les plus utiles : ajoutez une
ligne au corpus avec le texte et les valeurs attendues, puis lancez
`go test ./internal/detect`.

## Licence

[Apache 2.0](LICENSE).
