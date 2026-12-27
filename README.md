# PhishGuard — Détecteur multimodal de phishing (Partie 1)

Prototype **v1** (1 modalité : **texte + URL**) réalisé dans le cadre du module *Multimodal AI Systems Engineering (II3-IA 2026/2027)*.

## Structure du projet

- `docs/partie1_dossier.md` : fiche de validation, question de recherche, 4 sources résumées, schéma d'architecture.
- `data/test_set_10.json` : jeu de test de 10 exemples (5 phishing, 3 légitimes, 2 cas garde-fous).
- `detector.py` : moteur d'analyse v1 hors-ligne avec mesure du temps de réponse et 2 garde-fous.
- `evaluate.py` : évaluation automatique sur les 10 exemples et sauvegarde dans `results/v1_results.json`.
- `app.py` : interface web simple avec Streamlit.

## Lancer l'évaluation sur les 10 exemples

```bash
python evaluate.py
```

## Lancer l'interface web

```bash
pip install -r requirements.txt
streamlit run app.py
```
