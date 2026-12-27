"""Moteur de détection de phishing v1 (1 modalité : texte + URL).

Conçu pour fonctionner hors-ligne sans dépendre d'une API payante.
Si la variable d'environnement OPENAI_API_KEY est définie, un mode LLM
pourra être branché ultérieurement en Partie 2.
"""

from __future__ import annotations

import ipaddress
import re
import time
from dataclasses import asdict, dataclass
from typing import List
from urllib.parse import urlparse

# Base de référence minimale (marques -> domaines officiels légitimes)
OFFICIAL_BRAND_DOMAINS = {
    "paypal": ("paypal.com",),
    "microsoft": ("microsoft.com", "live.com", "office.com"),
    "apple": ("apple.com", "icloud.com"),
    "dhl": ("dhl.com",),
    "amazon": ("amazon.com", "amazon.fr"),
    "google": ("google.com",),
}

SUSPICIOUS_TLDS = (".xyz", ".top", ".click", ".ru", ".tk", ".zip", ".gq", ".ml")

URGENCY_KEYWORDS = (
    "urgent",
    "immédiatement",
    "immediatement",
    "suspendu",
    "blocage",
    "expire",
    "sous 24",
    "24 heures",
    "retour à l'expéditeur",
)

CREDENTIAL_KEYWORDS = (
    "mot de passe",
    "carte bancaire",
    "cvv",
    "confirmer votre identité",
    "vérifier le numéro",
    "frais de douane",
    "signin",
    "login",
    "auth",
)


@dataclass
class DetectionResult:
    verdict: str  # PHISHING | LEGITIME | INCERTAIN | INVALIDE
    score: int
    confidence: str  # haute | moyenne | faible | nulle
    domain: str
    reasons: List[str]
    latency_ms: float

    def to_dict(self) -> dict:
        return asdict(self)


def _normalize_text(value: str) -> str:
    return value.lower().strip()


def _extract_host(url: str) -> str:
    raw = url.strip()
    if not raw:
        return ""
    if not re.match(r"^https?://", raw, flags=re.IGNORECASE):
        raw = "http://" + raw
    parsed = urlparse(raw)
    return (parsed.hostname or "").lower()


def _is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _domain_matches(host: str, official_domains: tuple[str, ...]) -> bool:
    return any(host == d or host.endswith("." + d) for d in official_domains)


def analyze_text_and_url(url: str, text: str) -> DetectionResult:
    """Analyse une URL et un texte associé avec deux garde-fous intégrés."""
    start = time.perf_counter()

    url_clean = (url or "").strip()
    text_clean = (text or "").strip()

    # Garde-fou 1 : rejet des entrées vides ou invalides
    if not url_clean and not text_clean:
        return DetectionResult(
            verdict="INVALIDE",
            score=0,
            confidence="nulle",
            domain="",
            reasons=["Entrée rejetée : l'URL et le texte sont tous les deux vides."],
            latency_ms=round((time.perf_counter() - start) * 1000, 3),
        )

    host = _extract_host(url_clean)
    if url_clean and (not host or ("." not in host and not _is_ip_address(host))):
        return DetectionResult(
            verdict="INVALIDE",
            score=0,
            confidence="nulle",
            domain=host,
            reasons=[f"Entrée rejetée : URL invalide ({url_clean!r})."],
            latency_ms=round((time.perf_counter() - start) * 1000, 3),
        )

    combined = _normalize_text(f"{url_clean} {text_clean}")
    text_lower = _normalize_text(text_clean)

    score = 0
    reasons: List[str] = []

    # 1. Protocole non sécurisé
    if url_clean.lower().startswith("http://"):
        score += 1
        reasons.append("Protocole HTTP non chiffré détecté.")

    # 2. Adresse IP brute dans l'URL
    if host and _is_ip_address(host):
        score += 3
        reasons.append(f"L'URL utilise directement une adresse IP ({host}).")

    # 3. Extension (TLD) à risque
    if host and any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 2
        reasons.append(f"Extension de domaine suspecte ({host}).")

    # 4. Vérification de cohérence marque <-> domaine officiel
    brand_mismatch = False
    brand_official_match = False
    # Normalisation simple anti-typosquatting (0 -> o)
    host_normalized = host.replace("0", "o")

    for brand, official_domains in OFFICIAL_BRAND_DOMAINS.items():
        mentioned = brand in combined or brand in host_normalized
        if not mentioned:
            continue
        if host and _domain_matches(host, official_domains):
            brand_official_match = True
            reasons.append(f"Domaine officiel cohérent pour la marque « {brand} » ({host}).")
        elif host and (brand in host_normalized):
            brand_mismatch = True
            score += 3
            reasons.append(
                f"Incohérence marque/domaine : « {brand} » apparaît dans le domaine {host}, "
                f"qui n'appartient pas à {official_domains}."
            )

    # 5. Indices d'urgence
    urgency_hits = [kw for kw in URGENCY_KEYWORDS if kw in text_lower]
    if urgency_hits:
        score += 2
        reasons.append(f"Ton d'urgence détecté : {', '.join(urgency_hits[:3])}.")

    # 6. Demande d'identifiants / données sensibles
    cred_hits = [
        kw for kw in CREDENTIAL_KEYWORDS if re.search(rf"\b{re.escape(kw)}\b", combined)
    ]
    if cred_hits:
        score += 2
        reasons.append(f"Indices liés aux identifiants/paiement : {', '.join(cred_hits[:3])}.")

    # Garde-fou 2 : information insuffisante -> INCERTAIN
    if not brand_official_match and not brand_mismatch and score == 0 and len(text_clean) < 60:
        return DetectionResult(
            verdict="INCERTAIN",
            score=score,
            confidence="faible",
            domain=host,
            reasons=[
                "Information insuffisante : aucun signal clair de légitimité ou de phishing détecté."
            ],
            latency_ms=round((time.perf_counter() - start) * 1000, 3),
        )

    # Décision finale
    # Un domaine officiel en HTTPS qui contient simplement "signin" ou "mot de passe"
    # reste légitime s'il n'y a pas d'indice d'urgence ni de TLD suspect.
    if brand_official_match and not brand_mismatch and not urgency_hits and url_clean.lower().startswith("https://"):
        verdict = "LEGITIME"
        confidence = "haute"
    elif score >= 4 or (brand_mismatch and score >= 3):
        verdict = "PHISHING"
        confidence = "haute" if score >= 5 else "moyenne"
    elif score >= 2:
        verdict = "PHISHING"
        confidence = "faible"
    else:
        verdict = "LEGITIME"
        confidence = "moyenne"

    if not reasons:
        reasons.append("Aucun signal de risque significatif détecté.")

    return DetectionResult(
        verdict=verdict,
        score=score,
        confidence=confidence,
        domain=host,
        reasons=reasons,
        latency_ms=round((time.perf_counter() - start) * 1000, 3),
    )
