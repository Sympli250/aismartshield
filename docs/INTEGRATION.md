# Mettre AI Smart Shield devant une LiteLLM

Ce guide installe le proxy en mode `audit` : il observe et journalise, sans
rien modifier ni bloquer. Le retour arrière tient en une ligne.

```
avant :  interface ──────────────────────────▶ litellm:4000
après :  interface ──▶ aismartshield:4100 ──▶ litellm:4000
```

## 1. Ce qu'il faut

- Docker et Docker Compose sur le serveur.
- Le nom du réseau Docker de la LiteLLM et le nom de son service
  (`docker inspect <conteneur-litellm>` les donne).
- L'endroit où l'interface de chat règle l'adresse de l'API des modèles.

Une LiteLLM par proxy : pour plusieurs LiteLLM, lancez un service par
LiteLLM. Le binaire pèse une quinzaine de Mo et consomme peu.

## 2. La politique

Créez `policy.yaml` à côté de votre fichier Compose. En mode `audit`, les
actions ne sont pas appliquées : elles servent à voir dans le journal ce que
la politique ferait.

```yaml
mode: audit
upstream: "http://litellm:4000"

# En-têtes qui nomment l'utilisateur. Open WebUI les envoie quand
# ENABLE_FORWARD_USER_INFO_HEADERS=true (à vérifier sur votre version).
user_headers: [X-AISS-User, X-OpenWebUI-User-Email]

zones:
  - zone: ue
    models: ["mistral*", "*/mistral*"]
default_zone: hors_ue

policies:
  default:
    rules:
      SECRET: mask
      NIR: block
      CARTE_BANCAIRE: block
      IBAN: { ue: log, default: pseudonymize }
      EMAIL: { ue: log, default: pseudonymize }
      TELEPHONE: { ue: log, default: pseudonymize }
    dictionary:
      - "Diffusion restreinte"
```

Adaptez `zones` à vos noms de modèles : un modèle qui ne correspond à aucun
motif est rangé dans `default_zone`.

## 3. Le service

Ajoutez ce service à votre fichier Compose, sur le réseau de la LiteLLM.

```yaml
services:
  aismartshield:
    build:
      context: https://github.com/Sympli250/aismartshield.git#v0.3.0
      args:
        VERSION: v0.3.0
    image: aismartshield:v0.3.0
    restart: unless-stopped
    environment:
      AISS_UPSTREAM: "http://litellm:4000"     # le service LiteLLM
      AISS_MODE: "audit"
      AISS_HMAC_KEY: "${AISS_HMAC_KEY}"         # openssl rand -hex 32
      # AISS_MONGO_URI: "mongodb://mongo:27017" # facultatif
      AISS_ADMIN_KEY: "${AISS_ADMIN_KEY}"       # console ; openssl rand -hex 24
    volumes:
      - ./policy.yaml:/etc/aismartshield/policy.yaml:ro
    expose: ["4100"]
    ports: ["127.0.0.1:4101:4101"]             # console, sur l'hôte seulement
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    networks: [llm]                             # le réseau de la LiteLLM
```

Le port 4100 n'est pas publié sur l'hôte : seuls les conteneurs du réseau
joignent le proxy. Le port 4101 de la console n'est ouvert que sur l'adresse
locale de l'hôte.

```bash
echo "AISS_HMAC_KEY=$(openssl rand -hex 32)" >> .env
echo "AISS_ADMIN_KEY=$(openssl rand -hex 24)" >> .env
docker compose up -d --build aismartshield
docker compose ps aismartshield        # doit passer à « healthy »
docker compose logs aismartshield      # « écoute sur :4100 … (mode audit) »
```

Sans Docker, le binaire Linux des
[versions publiées](https://github.com/Sympli250/aismartshield/releases)
se lance tel quel : `AISS_UPSTREAM=http://127.0.0.1:4000 ./aismartshield policy.yaml`.

## 4. Vérifier avant de brancher

Depuis un conteneur du même réseau, envoyez un appel au proxy avec une vraie
clé LiteLLM. Le numéro de carte ci-dessous est un numéro de test.

```bash
docker run --rm --network <réseau> curlimages/curl -s \
  http://aismartshield:4100/v1/chat/completions \
  -H "Authorization: Bearer $CLE_LITELLM" -H "Content-Type: application/json" \
  -d '{"model":"<un-modèle>","messages":[{"role":"user","content":"Test : carte 4111 1111 1111 1111, réponds OK."}]}'
```

Attendu : la réponse normale du modèle (le mode audit ne bloque pas), puis
dans `docker compose logs aismartshield` deux lignes, quelques secondes plus
tard :

```json
{"event":"detection","type":"CARTE_BANCAIRE","count":1,"action":"block","enforced":false, ...}
{"event":"request","status":200,"analyzed":true,"detections":1,"analyze_ms":0.2,"added_ms":0.2,"upstream_ms":412.5,"total_ms":1233.1, ...}
```

Vérifiez aussi `/v1/models` et un appel en streaming (`"stream":true`).

## 5. Brancher l'interface

Remplacez l'adresse de l'API des modèles dans l'interface :

```
http://litellm:4000/v1   →   http://aismartshield:4100/v1
```

Pour Open WebUI, c'est `OPENAI_API_BASE_URL` (ou la connexion réglée dans
Administration → Connexions, qui prime sur la variable). Redémarrez
l'interface, puis faites une conversation complète : message, streaming,
pièce jointe, outil.

## 6. Retour arrière

Remettez `http://litellm:4000/v1` dans l'interface et redémarrez-la. Le
proxy peut rester en marche : plus rien ne passe par lui.

## 7. Lire le journal

| Question | Où regarder |
|---|---|
| Combien le proxy ajoute-t-il ? | `added_ms` des événements `request` |
| Que ferait la politique ? | `action` des événements `detection` (`enforced:false`) |
| Qui envoie quoi ? | `user`, `model`, `type`, `count` |
| Une requête non analysée ? | événements `unanalyzed` |
| Des événements perdus ? | `aiss_events_dropped_total` dans `/metrics` |

Avec MongoDB (`AISS_MONGO_URI`), les événements sont dans la base
`aismartshield`, collection `dlp_events` :

```javascript
// Latence ajoutée, moyenne et maximum
db.dlp_events.aggregate([{ $match: { event: "request", analyzed: true } },
  { $group: { _id: null, moyenne: { $avg: "$added_ms" }, max: { $max: "$added_ms" }, appels: { $sum: 1 } } }])

// Ce que la politique aurait fait, par catégorie
db.dlp_events.aggregate([{ $match: { event: "detection" } },
  { $group: { _id: { type: "$type", action: "$action" }, valeurs: { $sum: "$count" } } }])
```

## 8. Ouvrir la console

La console écoute sur `127.0.0.1:4101` de l'hôte. Depuis votre poste, ouvrez
un tunnel SSH puis `http://localhost:4101` :

```bash
ssh -L 4101:127.0.0.1:4101 utilisateur@serveur
```

La clé demandée est celle de `AISS_ADMIN_KEY`. Pour un accès permanent,
placez la console derrière votre proxy inverse, en HTTPS et avec un contrôle
d'accès : elle parle en HTTP et n'a qu'une clé. Ne publiez jamais le port
4101 sur Internet.

## 9. Plus tard : appliquer la politique

Quand le journal ne montre plus de faux positifs gênants, passez
`AISS_MODE` à `enforce` et redémarrez le proxy. Les blocages sont alors
renvoyés au format d'erreur OpenAI, code `dlp_blocked`, avec un message en
français que l'interface peut afficher.
