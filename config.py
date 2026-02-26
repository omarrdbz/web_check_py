# config.py — Configuración central del auditor de seguridad web.
# Todas las constantes y parámetros ajustables se centralizan aquí.

from typing import Dict, List, Tuple

# ── Configuración de red ──────────────────────────────────────────────
REQUEST_TIMEOUT: int = 15  # segundos
USER_AGENT: str = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)

# ── Encabezados de seguridad esperados ────────────────────────────────
# Principales: los 6 que evalúa securityheaders.com para la calificación.
# Adicionales: buenos tenerlos, pero su ausencia no es un fallo.
# Cada entrada: (nombre_header, descripción_corta)
CORE_SECURITY_HEADERS: List[Tuple[str, str]] = [
    ("Strict-Transport-Security", "HSTS"),
    ("Content-Security-Policy", "CSP"),
    ("X-Content-Type-Options", "MIME sniffing protection"),
    ("X-Frame-Options", "Clickjacking protection"),
    ("Referrer-Policy", "Referrer leakage control"),
    ("Permissions-Policy", "Browser features restriction"),
]

ADDITIONAL_SECURITY_HEADERS: List[Tuple[str, str]] = [
    ("X-XSS-Protection", "XSS filter (legacy/deprecated)"),
    ("Cross-Origin-Opener-Policy", "COOP"),
    ("Cross-Origin-Resource-Policy", "CORP"),
    ("Cross-Origin-Embedder-Policy", "COEP"),
]

# ── Listas DNSBL para verificación de reputación ─────────────────────
DNSBL_SERVERS: List[str] = [
    "zen.spamhaus.org",
    "b.barracudacentral.org",
    "bl.spamcop.net",
    "dnsbl.sorbs.net",
    "ips.backscatterer.org",
]

# ── Encabezados que revelan tecnología ────────────────────────────────
TECHNOLOGY_HEADERS: List[str] = [
    "Server",
    "X-Powered-By",
    "X-AspNet-Version",
    "X-AspNetMvc-Version",
    "X-Generator",
    "X-Drupal-Cache",
    "X-Varnish",
    "X-Turbo-Charged-By",
    "X-Pingback",
    "X-Runtime",
    "X-Request-Id",
    "Via",
]

# ── Umbral de edad de dominio (en días) ───────────────────────────────
DOMAIN_AGE_SUSPICIOUS_DAYS: int = 30

# ── Umbral de certificado próximo a expirar (en días) ─────────────────
TLS_EXPIRY_WARNING_DAYS: int = 30

# ── Reporte CSV ───────────────────────────────────────────────────────
CSV_FILENAME_TEMPLATE: str = "audit_report_{timestamp}.csv"
CSV_ENCODING: str = "utf-8-sig"  # BOM para compatibilidad con Excel

# ── Categorías del reporte ────────────────────────────────────────────
CATEGORIES: Dict[str, str] = {
    "security_headers": "Encabezados de Seguridad",
    "tls_certificate": "Certificado TLS",
    "protocol_version": "Versión de Protocolo",
    "domain_info": "Edad y Propiedad del Dominio",
    "reputation": "Reputación",
    "cookie_hygiene": "Higiene de Cookies",
    "technology": "Detección de Tecnología",
}
