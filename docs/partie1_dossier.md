# Partie 1 — Détecteur multimodal de phishing (PhishGuard)

> **Module** : Multimodal AI Systems Engineering (II3-IA, 2026/2027)  
> **Thème libre (Cybersécurité)** : Assistant multimodal d’analyse de pages web et d’emails suspects

---

## 1. Groupe

- **Membre 1** : Ghaith Sayari
- **Membre 2** : Sahar Elloumi
- **Membre 3** : Farah Grissa

---

## 2. Fiche de validation du thème 

- **Titre proposé** : *PhishGuard : Détecteur multimodal de phishing (URL/texte + capture d’écran)*
- **Problème** : Les attaques de phishing contournent de plus en plus les filtres textuels classiques en utilisant des techniques visuelles (faux logos, pages composées d’images sans texte HTML, caractères homographes, urgence graphique).
- **Entrées** :
  - **Version 1 (Partie 1 — 1 modalité)** : URL + texte extrait (email ou page web).
  - **Version finale (2 modalités)** : URL/texte + capture d’écran (image) de la page ou du mail suspect.
- **Sorties** : Verdict structuré (`PHISHING`, `LEGITIME` ou `INCERTAIN`), score de confiance, indices explicables (ex. *marque détectée vs domaine incohérent*, *termes d’urgence*), et temps de réponse mesuré.
- **Composant d’orchestration** : Pipeline en plusieurs étapes (validation des entrées → extraction de signaux heuristiques → analyse LLM/VLM → vérification de cohérence marque/domaine → garde-fou d’incertitude).
- **Garde-fous** :
  1. Rejet des entrées invalides (texte vide, format non supporté, image corrompue).
  2. Réponse « `INCERTAIN` — information insuffisante » lorsque les indices sont trop faibles ou ambigus.

---

## 3. Question de recherche

> **Question principale** :  
> *L’ajout de la modalité visuelle (capture d’écran analysée par un VLM) à l’analyse textuelle (URL et texte extrait) améliore-t-il la détection des pages de phishing — notamment dans les cas obfusqués ou d’usurpation de marque — et quel est le compromis en temps de réponse ?*

### Variantes qui seront comparées dans la suite du projet
- **Variante A (baseline — Partie 1)** : Texte seul (URL + contenu textuel extrait).
- **Variante B (multimodale)** : Texte + capture d’écran (VLM / vérification visuelle marque vs domaine).

### Hypothèses testables
- **H1** : La variante multimodale augmente le **rappel** sur les phishing visuels / obfusqués (ex. texte minimal dans le HTML, faux logo).
- **H2** : Elle augmente le **temps de réponse** moyen et peut réduire la précision si l’image ne contient pas de demande d’identifiants (faux positifs de type « article mentionnant une marque »).

---

## 4. Bibliographie (4 sources lues et résumées)

### Source 1 — *Phishpedia: A Hybrid Deep Learning Based Approach to Visually Identify Phishing Webpages*
- **Auteurs** : Yun Lin, Ruofan Liu, Dinil Mon Divakaran, Jun Yang Ng, Qing Zhou Chan, Yiwen Lu, Yuxuan Si, Fan Zhang, Jin Song Dong
- **Publication** : *30th USENIX Security Symposium*, 2021
- **Lien** : https://www.usenix.org/conference/usenixsecurity21/presentation/lin-yun
- **Résumé** : Phishpedia détecte le phishing par **cohérence visuelle** plutôt que par simple classification binaire. Il combine un détecteur d’objets pour localiser le logo d’une marque et un réseau siamois pour identifier la marque imitée, puis vérifie si le domaine de l’URL appartient bien à cette marque. Son avantage majeur est l’**explicabilité** (il nomme la marque ciblée) et sa résistance aux changements de mise en page.

### Source 2 — *Inferring Phishing Intention via Webpage Appearance and Dynamics: A Deep Vision Based Approach (PhishIntention)*
- **Auteurs** : Ruofan Liu, Yun Lin, Xianglin Yang, Siang Hwee Ng, Dinil Mon Divakaran, Jin Song Dong
- **Publication** : *31st USENIX Security Symposium*, 2022
- **Lien** : https://www.usenix.org/conference/usenixsecurity22/presentation/liu-ruofan
- **Résumé** : PhishIntention corrige la principale limite de Phishpedia (les faux positifs quand un logo apparaît sur un site légitime comme un article de presse). En plus d’identifier la marque, il vérifie l’**intention de vol d’identifiants** (formulaires de connexion, champs mot de passe, interactions dynamiques), réduisant fortement les faux positifs en conditions réelles (**−86,5 %** par rapport aux baselines).

### Source 3 — *Multimodal Large Language Models for Phishing Webpage Detection and Identification*
- **Auteurs** : Jehyun Lee, Peiyuan Lim, Bryan Hooi, Dinil Mon Divakaran
- **Publication** : *eCrime 2024 / arXiv:2408.05941*, 2024
- **Lien** : https://arxiv.org/abs/2408.05941
- **Résumé** : Cet article montre comment les **MLLM** (grands modèles multimodaux) peuvent détecter le phishing en deux phases : extraire l’identité de la marque à partir des éléments visuels (logos, thèmes, favicons) sur la capture d’écran, puis vérifier la cohérence avec le **nom de domaine de l’URL**. Il constitue la base directe de notre architecture multimodale.

### Source 4 — *How Can We Effectively Use LLMs for Phishing Detection?*
- **Auteurs** : Fujiao Ji, Doowon Kim
- **Publication** : *arXiv:2511.09606*, novembre 2025
- **Lien** : https://arxiv.org/abs/2511.09606
- **Résumé** : Cette étude compare systématiquement plusieurs modalités d’entrée (**captures d’écran, logos, HTML et URL**) sur des modèles commerciaux et open-source (GPT-4.1, Gemini 2.0 Flash, Qwen, Llama, Janus, DeepSeek-VL2, R1). Elle montre que les captures d’écran excellent pour l’identification de marque, mais que combiner plusieurs modalités n'aide pas toujours et dégrade parfois les résultats — ce que nous voulons vérifier dans ce projet.

---

## 5. Schéma d’architecture

### Architecture cible (multimodale) & périmètre v1 (Partie 1)

```mermaid
flowchart LR
    U["Utilisateur<br/>(Interface Streamlit / Gradio)"] --> V["Garde-fou 1 :<br/>Validation des entrées"]
    V -->|"Entrée invalide"| ERR["Message de rejet<br/>explicite"]
    V -->|"Texte + URL<br/>(v1 : Partie 1)"| T["Extracteur heuristique<br/>URL & signaux textuels"]
    V -.->|"Capture d'écran<br/>(v2 : Partie 2)"| I["Analyse visuelle VLM<br/>(logo, marque, formulaire)"]

    T --> O["Orchestrateur de décision<br/>(LLM / VLM + règles)"]
    I -.-> O

    K["Base de référence<br/>(domaines légitimes,<br/>règles phishing)"] --> O

    O --> G2["Garde-fou 2 :<br/>Seuil d'incertitude"]
    G2 --> R["Réponse structurée :<br/>Verdict + Explication +<br/>Temps de réponse (ms)"]
```

*(Les flèches en pointillés représentent la 2e modalité — capture d’écran — qui sera ajoutée en Partie 2.)*


---

## 6. Résultats de la version 1.1 (URL + texte)

| Mesure | Jeu de 10 exemples |
|---|---|
| Réponses correctes | 8/10 |
| Phishing détectés | 4/5 |
| Fausses alertes | 1/3 |
| Garde-fous corrects | 2/2 |

**Les deux échecs :**
- **Exemple 5** (URL neutre, texte minimal) : `INCERTAIN`. Le faux logo et le formulaire ne sont visibles que sur la page. C'est le cas que la capture d'écran doit résoudre.
- **Exemple 8** (article de presse sur le phishing) : fausse alerte. Les règles repèrent les mots, pas l'intention de la page.

## 7. Limites

- Règles fixes et 6 marques connues : une marque absente de la liste n'est pas protégée.
- 10 exemples écrits à la main : le score illustre le fonctionnement, il ne mesure pas une performance générale.
- `data/robustesse.json` regroupe des erreurs connues de la v1, qui ont servi à la corriger. C'est un test de non-régression, pas une évaluation indépendante.
- Un site légitime inconnu reçoit `INCERTAIN` : le système préfère ne pas conclure sans preuve.
