"""Interface Streamlit simple pour PhishGuard v1.1 (modalité texte + URL).

Lancement :
    streamlit run app.py
"""

import streamlit as st

from detector import analyze_text_and_url

st.set_page_config(page_title="PhishGuard v1.1 — Détection de phishing", page_icon="🛡️")

st.title("🛡️ PhishGuard v1.1 (Prototype — 1 modalité)")
st.caption("Analyse d'une URL et d'un contenu textuel (email ou page web) avec deux garde-fous intégrés.")

url = st.text_input("URL suspecte", placeholder="https://exemple.com/login")
text = st.text_area(
    "Texte du message ou extrait de la page",
    placeholder="Collez ici le texte de l'email ou de la page...",
    height=150,
)

if st.button("Analyser", type="primary"):
    result = analyze_text_and_url(url, text)

    col1, col2, col3 = st.columns(3)
    col1.metric("Verdict", result.verdict)
    col2.metric("Confiance", result.confidence)
    col3.metric("Temps de réponse", f"{result.latency_ms:.3f} ms")

    st.subheader("Indices relevés")
    for reason in result.reasons:
        st.write(f"- {reason}")

    with st.expander("Voir la sortie JSON structurée"):
        st.json(result.to_dict())
