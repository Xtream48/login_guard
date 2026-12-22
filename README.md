# Login Guard

Intégration Home Assistant qui surveille les connexions à votre instance et
vous alerte en cas de connexion (réussie ou échouée) depuis une IP publique
inconnue, avec géolocalisation, et deux actions directes depuis la
notification : **« C'était moi »** (whitelist) ou **« Bloquer »**.

## Fonctionnement

- **Connexions réussies** : scrutation périodique de `.storage/auth` (le
  même mécanisme que l'onglet *Paramètres → Personnes → Sécurité*). Les IP
  privées/LAN sont ignorées automatiquement — seule une IP publique jamais
  vue (et non approuvée) déclenche une alerte.
- **Échecs de connexion** : écoute de l'événement core `login_attempt`, avec
  anti-spam (une alerte max par IP toutes les 15 minutes).
- **Géolocalisation** : [ip-api.com](https://ip-api.com) (gratuit, sans
  clé), désactivable dans les options de l'intégration.
- **Notification actionnable** : envoyée via le service `notify` de votre
  choix (compatible `mobile_app` et `html5`), avec deux boutons natifs
  (appui long sur mobile pour les voir). Une notification persistante
  est aussi créée dans l'interface HA, avec les deux mêmes actions sous
  forme de liens cliquables en un clic (ouverture en nouvel onglet) —
  liens à usage unique, valables 24h, invalidés dès qu'une des deux
  actions est utilisée.
- **Blocage** : s'appuie sur le mécanisme natif de bannissement IP de Home
  Assistant (celui qui écrit `ip_bans.yaml`), donc aucune dépendance
  fragile à un middleware maison. Une IP bloquée se voit couper toute
  requête HTTP vers l'instance, et sa session active est immédiatement
  révoquée. Refuse de bloquer une IP privée (anti-auto-verrouillage).

## Installation

### Via le Marketplace Home Assistant (recommandé)

1. Ouvrir le panneau **Marketplace** (icône boutique dans la barre
   latérale) — accepter l'avertissement initial si c'est la première
   utilisation.
2. Ajouter ce dépôt comme **dépôt personnalisé** : `kodehart/login_guard`,
   catégorie *Intégration*.
3. Installer, puis redémarrer Home Assistant.

### Manuellement

1. Copier le dossier `custom_components/login_guard` de ce dépôt dans le
   `custom_components/` de votre configuration Home Assistant.
2. Redémarrer Home Assistant (obligatoire pour qu'une nouvelle intégration
   personnalisée soit détectée).

### Configuration

1. **Paramètres → Appareils et services → Ajouter une intégration →
   Login Guard**, ou directement via le bouton ci-dessous (après le
   redémarrage) :

   [![Ouvrir votre instance Home Assistant et démarrer la configuration de cette intégration.](https://my.home-assistant.io/badges/config_flow_start.svg)](https://my.home-assistant.io/redirect/config_flow_start/?domain=login_guard)

2. Renseigner le service de notification à utiliser (sans le préfixe
   `notify.`), l'intervalle de scrutation des sessions, et si la
   géolocalisation doit être activée.

## Entités

| Entité | Description |
|---|---|
| `sensor.login_guard_derniere_alerte` | Dernière connexion détectée (IP, utilisateur, ville, pays, FAI...) |
| `sensor.login_guard_ips_bloquees` | Nombre d'IP bloquées — lit directement la liste native de HA (`ip_bans.yaml`), donc inclut aussi les bannissements automatiques après plusieurs échecs |
| `sensor.login_guard_ips_de_confiance` | IP marquées comme fiables (pas d'alerte pour une connexion réussie depuis ces IP) |

## Services

| Service | Paramètre | Effet |
|---|---|---|
| `login_guard.mark_trusted` | `ip` | Ajoute l'IP à la liste de confiance |
| `login_guard.block_ip` | `ip` | Bloque l'IP (refuse les IP privées) et révoque les sessions actives associées |
| `login_guard.unblock_ip` | `ip` | Débloque l'IP |

## Limites connues

- La détection des échecs de connexion dépend du format exact de
  l'événement `login_attempt`, qui peut varier selon la version de Home
  Assistant — vérifier en conditions réelles après mise à jour majeure de
  HA.
- Toute modification du code Python de cette intégration nécessite un
  redémarrage complet de Home Assistant (un simple rechargement de
  l'entrée de configuration ne recharge pas le module Python en mémoire).

## Licence

MIT — voir [LICENSE](LICENSE).
