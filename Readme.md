# Les Chiens – Boutique e-commerce
## 🔒 Sécurité

### 1. Schéma des flux et frontières de confiance

```mermaid
flowchart LR
    subgraph Internet["🌍 Zone non fiable (Internet)"]
        C[👤 Client - navigateur]
        A[🛠️ Admin - navigateur]
    end
    subgraph Serveur["🔒 Zone de confiance (notre serveur)"]
        F[Site web / Front]
        API[API / Back-end]
        DB[(Base de données<br/>clients, commandes, produits)]
        S[Stockage images produits]
    end
    subgraph Tiers["🏦 Services externes"]
        P[Paiement - Stripe]
        M[Envoi d'emails]
    end

    C -- "login, panier, commande" --> F
    A -- "ajout/modif produits" --> F
    F -- "requêtes HTTPS + cookie de session" --> API
    API -- "requêtes SQL" --> DB
    API -- "upload images" --> S
    API -- "paiement" --> P
    P -- "confirmation (webhook)" --> API
    API -- "email de confirmation" --> M
```

**Frontières de confiance :**
- Entre le navigateur et le serveur : tout ce qui vient du client peut être modifié par un attaquant.
- Entre l'API et la base de données : seule l'API a le droit de parler à la base.
- Entre notre serveur et les services externes (paiement, emails).

### 2. Surfaces d'entrée

| Surface | Exemples dans la boutique |
|---|---|
| Formulaires | Inscription, connexion, adresse de livraison, avis produits, recherche |
| URL | `/produit/12`, `/commande/345`, `/recherche?q=...` |
| Cookies | Cookie de session (utilisateur connecté), panier |
| Fichiers | Upload des images produits (espace admin) |
| API | `/api/panier`, `/api/commande`, `/api/paiement`, webhook de paiement |
| Dépendances | Librairies npm / pip utilisées par le projet |

### 3. Top 5 des menaces (de la plus grave à la moins grave)

| # | Menace | Par où elle entre | Conséquence | Première parade |
|---|---|---|---|---|
| 1 | **Injection SQL** | Barre de recherche, formulaire de connexion | Vol de toute la base : clients, adresses, mots de passe | Requêtes préparées (ORM), jamais de SQL construit avec du texte utilisateur |
| 2 | **Accès aux commandes d'un autre client (IDOR)** | URL `/commande/345` : on change le numéro | Lecture des noms, adresses et achats des autres clients | Vérifier côté serveur que la commande appartient bien à l'utilisateur connecté |
| 3 | **Modification du prix** | Requête `/api/panier` ou `/api/commande` modifiée | Acheter un produit à 0,01 € | Le prix est toujours recalculé par le serveur depuis la base, jamais pris du client |
| 4 | **Vol de session / de compte** | Cookie de session, formulaire de connexion (force brute) | L'attaquant se connecte à la place du client ou de l'admin | Mots de passe hachés (bcrypt), cookie `HttpOnly` + `Secure`, limite de tentatives de connexion |
| 5 | **XSS (code JavaScript injecté)** | Avis produits, nom, adresse | Le script s'exécute chez les autres visiteurs et vole leur session | Échapper tout ce qui est affiché, filtrer les entrées, en-tête CSP |

### 4. Menace la plus grave

**L'injection SQL**, qui entre par la **barre de recherche** et le **formulaire de connexion**.
Si un attaquant tape du code SQL au lieu d'un mot normal, il peut lire ou supprimer toute la base de données (clients, commandes, mots de passe). La parade : utiliser des requêtes préparées pour que le texte tapé ne soit jamais exécuté comme du code.
