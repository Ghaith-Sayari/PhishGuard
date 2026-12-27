"""Moteur de détection de phishing v1.1 (1 modalité : texte + URL).

Règles à points, hors ligne, sans modèle. Principe de décision :
- PHISHING  : domaine qui imite une marque, ou plusieurs indices concordants ;
- LEGITIME  : le domaine appartient officiellement à une marque connue ;
- INCERTAIN : tout le reste (l'absence d'indice n'est pas une preuve) ;
- INVALIDE  : entrée vide ou URL mal formée.
"""

from __future__ import annotations

import ipaddress
import re
import time
import unicodedata
from dataclasses import asdict, dataclass
from typing import List
from urllib.parse import urlparse

# Marques -> domaines officiels (liste volontairement courte, à étendre en v2)
OFFICIAL_BRAND_DOMAINS = {
    "paypal": ("paypal.com", "paypal.fr", "paypal.me"),
    "microsoft": ("microsoft.com", "live.com", "office.com", "microsoftonline.com"),
    "apple": ("apple.com", "icloud.com"),
    "dhl": ("dhl.com", "dhl.fr", "dhl.de"),
    "amazon": ("amazon.com", "amazon.fr", "amazon.de", "amazon.es", "amazon.it", "amazon.co.uk"),
    "google": ("google.com", "google.fr", "google.de", "google.tn", "google.co.uk"),
}

# Services où n'importe qui peut publier : le domaine ne prouve rien.
USER_CONTENT_HOSTS = (
    "sites.google.com",
    "docs.google.com",
    "forms.gle",
    "github.io",
    "web.app",
    "firebaseapp.com",
    "blogspot.com",
)

SUSPICIOUS_TLDS = (".xyz", ".top", ".click", ".ru", ".tk", ".zip", ".gq", ".ml")

# Mots souvent collés à une marque dans un faux domaine (appleid, paypalsecure...)
BRAND_SUFFIXES = ("id", "secure", "security", "login", "support", "verify", "account", "pay")

URGENCY_PATTERNS = (
    r"urgent\w*",
    r"imm[ée]diatement",
    r"suspendue?s?",
    r"blocage",
    r"expire\w*",
    r"sous 24",
    r"24 heures",
    r"retour à l'expéditeur",
    r"immediately",
    r"suspended",
    r"locked",
    r"within 24",
)

CREDENTIAL_PATTERNS = (
    r"mots? de passe",
    r"carte bancaire",
    r"cvv",
    r"confirmer votre identité",
    r"vérifier le numéro",
    r"frais de douane",
    r"informations (?:de paiement|de facturation|personnelles|bancaires)",
    r"passwords?",
    r"credit card",
    r"verify your (?:account|identity)",
)

URL_LOGIN_PATTERN = r"\b(?:signin|login|auth|verify|verification)\b"

# Lettres d'autres alphabets visuellement identiques à des lettres latines
HOMOGLYPHS = str.maketrans("аеорсухіјѕԁοαν", "aeopcyxijsdoav")

HOST_LABEL = re.compile(r"^(?!-)[\w-]{1,63}(?<!-)$")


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


def _is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _extract_host(url: str) -> str:
    """Renvoie le nom d'hôte, ou une chaîne vide si l'URL est mal formée."""
    raw = url.strip()
    if not re.match(r"^https?://", raw, flags=re.IGNORECASE):
        if re.match(r"^[a-z][a-z0-9+.-]*:(?!\d)", raw, flags=re.IGNORECASE):
            return ""  # autre protocole : javascript:, ftp:, data:...
        raw = "http://" + raw
    try:
        host = (urlparse(raw).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""
    if _is_ip_address(host):
        return host
    if host.startswith("xn--") or ".xn--" in host:
        try:
            host = host.encode("ascii").decode("idna")
        except UnicodeError:
            return ""
    labels = host.split(".")
    if len(labels) < 2 or not all(HOST_LABEL.match(label) for label in labels):
        return ""
    if labels[-1].isdigit():  # 999.999.999.999
        return ""
    return host


def _domain_matches(host: str, domains: tuple[str, ...]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def _normalize_lookalikes(token: str) -> str:
    """Ramène les caractères trompeurs à la lettre imitée (paypa1 -> paypal)."""
    token = unicodedata.normalize("NFKC", token).translate(HOMOGLYPHS)
    for fake, real in (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s")):
        token = token.replace(fake, real)
    return token


def _brand_in_host(brand: str, host: str) -> bool:
    """Cherche la marque comme mot entier du domaine (pineapple != apple)."""
    candidates = {brand} | {brand + suffix for suffix in BRAND_SUFFIXES}
    for token in re.split(r"[.\-_]", host):
        if token in candidates or _normalize_lookalikes(token) in candidates:
            return True
    return False


def _find(patterns: tuple[str, ...], text: str) -> List[str]:
    hits = []
    for pattern in patterns:
        match = re.search(rf"\b{pattern}\b", text)
        if match:
            hits.append(match.group(0))
    return hits


def analyze_text_and_url(url: str, text: str) -> DetectionResult:
    """Analyse une URL et un texte associé avec deux garde-fous intégrés."""
    start = time.perf_counter()
    url_clean = (url or "").strip()
    text_clean = (text or "").strip()
    host = ""

    def result(verdict: str, score: int, confidence: str, reasons: List[str]) -> DetectionResult:
        latency = round((time.perf_counter() - start) * 1000, 3)
        return DetectionResult(verdict, score, confidence, host, reasons, latency)

    # Garde-fou 1 : rejet des entrées vides ou invalides
    if not url_clean and not text_clean:
        return result("INVALIDE", 0, "nulle", ["Entrée rejetée : l'URL et le texte sont tous les deux vides."])
    if url_clean:
        host = _extract_host(url_clean)
        if not host:
            return result("INVALIDE", 0, "nulle", [f"Entrée rejetée : URL invalide ({url_clean!r})."])

    text_lower = text_clean.lower()
    score = 0
    reasons: List[str] = []

    # 1. Indices techniques de l'URL
    if url_clean.lower().startswith("http://"):
        score += 1
        reasons.append("Protocole HTTP non chiffré.")
    if host and _is_ip_address(host):
        score += 3
        reasons.append(f"L'URL utilise directement une adresse IP ({host}).")
    if host.endswith(SUSPICIOUS_TLDS):
        score += 2
        reasons.append(f"Extension de domaine à risque ({host}).")
    if any(ord(c) > 127 for c in host) and _normalize_lookalikes(host).isascii():
        score += 2
        reasons.append("Le domaine contient des lettres d'un autre alphabet qui imitent des lettres latines.")
    if re.search(URL_LOGIN_PATTERN, url_clean.lower()):
        score += 1
        reasons.append("L'URL mentionne une page de connexion ou de vérification.")

    # 2. Cohérence marque <-> domaine
    user_content = bool(host) and _domain_matches(host, USER_CONTENT_HOSTS)
    official = False
    if user_content:
        reasons.append(f"{host} héberge des pages publiées par des tiers : le domaine ne prouve rien.")
    elif host:
        for brand, domains in OFFICIAL_BRAND_DOMAINS.items():
            if _domain_matches(host, domains):
                official = True
                reasons.append(f"Domaine officiel de « {brand} » ({host}).")
                break
    imitation = False
    if host and not official:
        for brand, domains in OFFICIAL_BRAND_DOMAINS.items():
            if not user_content and _brand_in_host(brand, host):
                imitation = True
                score += 3
                reasons.append(f"Le domaine {host} imite « {brand} » sans lui appartenir.")
            elif re.search(rf"\b{brand}\b", text_lower):
                score += 2
                reasons.append(f"Le texte cite « {brand} », mais {host} n'est pas un domaine officiel de la marque.")

    # 3. Indices du texte
    urgency = _find(URGENCY_PATTERNS, text_lower)
    if urgency:
        score += 2
        reasons.append(f"Ton d'urgence : {', '.join(urgency[:3])}.")
    credentials = _find(CREDENTIAL_PATTERNS, text_lower)
    if credentials:
        score += 2
        reasons.append(f"Données sensibles évoquées : {', '.join(credentials[:3])}.")

    # Décision
    if official and url_clean.lower().startswith("https://"):
        return result("LEGITIME", score, "haute", reasons)
    if imitation or score >= 4:
        return result("PHISHING", score, "haute" if score >= 6 else "moyenne", reasons)

    # Garde-fou 2 : pas assez d'indices pour conclure
    reasons.append("Information insuffisante pour conclure avec l'URL et le texte seuls.")
    return result("INCERTAIN", score, "faible", reasons)
