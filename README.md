# PhishGuard — Détecteur multimodal de phishing (Partie 1)

Prototype **v1.1** (1 modalité : **texte + URL**) réalisé dans le cadre du module *Multimodal AI Systems Engineering (II3-IA 2026/2027)*.

## Structure du projet

- `docs/partie1_dossier.md` : fiche de validation, question de recherche, 4 sources résumées, schéma d'architecture, résultats et limites.
- `data/test_set_10.json` : jeu de test de 10 exemples (5 phishing, 3 légitimes, 2 cas garde-fous).
- `data/robustesse.json` : 18 cas de non-régression (erreurs connues de la v1).
- `detector.py` : moteur d'analyse hors ligne, avec mesure du temps de réponse et 2 garde-fous.
- `evaluate.py` : évaluation automatique (précision, rappel, fausses alertes, URL seule / texte seul).
- `results/` : résultats enregistrés (`v1_results.json` = première version, avec l'ancien exemple 5).
- `app.py` : interface web simple avec Streamlit.

## Lancer l'évaluation

```bash
python evaluate.py
python evaluate.py --robustesse
```

## Lancer l'interface web

```bash
pip install -r requirements.txt
streamlit run app.py
```

## Verdicts

- `PHISHING` : domaine qui imite une marque, ou plusieurs indices concordants
- `LEGITIME` : domaine officiel d'une marque connue
- `INCERTAIN` : information insuffisante
- `INVALIDE` : entrée vide ou URL mal formée
