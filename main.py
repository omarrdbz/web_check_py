# main.py — Punto de entrada del auditor de seguridad web.
# Orquesta todos los módulos de verificación y genera el reporte CSV.
# Mensajes en consola en español; código en inglés.

import argparse
import logging
import sys
from urllib.parse import urlparse
from typing import Any, Dict, List

import requests

from config import REQUEST_TIMEOUT, USER_AGENT
from checkers import (
    security_headers,
    tls_certificate,
    protocol_version,
    domain_info,
    reputation,
    cookie_hygiene,
    technology_detection,
)
from report import csv_generator

# ── Configuración del logger ──────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s │ %(levelname)-7s │ %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)


def main() -> None:
    """Punto de entrada principal — parsea argumentos y ejecuta la auditoría."""
    parser = argparse.ArgumentParser(
        description="Auditor de seguridad web — verifica encabezados, TLS, "
        "WHOIS, reputación, cookies y tecnologías.",
    )
    parser.add_argument(
        "urls",
        nargs="+",
        help="Una o más URLs a auditar (ej. https://example.com)",
    )
    parser.add_argument(
        "-o", "--output",
        default=".",
        help="Directorio de salida para el CSV (por defecto: directorio actual)",
    )

    args = parser.parse_args()

    logger.info("=" * 60)
    logger.info("🔒 AUDITOR DE SEGURIDAD WEB")
    logger.info("=" * 60)

    all_results: List[Dict[str, Any]] = []

    for url in args.urls:
        result = audit_site(url)
        if result:
            all_results.append(result)

    if not all_results:
        logger.error("❌ No se pudo auditar ningún sitio. Abortando.")
        sys.exit(1)

    # Generar reporte CSV
    logger.info("")
    logger.info("─" * 60)
    logger.info("📊 GENERANDO REPORTE")
    logger.info("─" * 60)
    csv_path = csv_generator.generate(all_results, output_dir=args.output)
    logger.info(f"✅ Reporte guardado en: {csv_path}")
    logger.info("=" * 60)

    # Resumen final
    _print_summary(all_results)


def audit_site(url: str) -> Dict[str, Any] | None:
    """Ejecuta todas las verificaciones para una URL.

    Args:
        url: URL completa del sitio a auditar.

    Returns:
        Diccionario con todos los resultados, o None si falló la conexión.
    """
    logger.info("")
    logger.info("━" * 60)
    logger.info(f"🌐 Auditando: {url}")
    logger.info("━" * 60)

    # Extraer hostname del URL
    parsed = urlparse(url)
    hostname = parsed.hostname
    if not hostname:
        logger.error(f"❌ URL inválida: {url}")
        return None

    # Realizar la solicitud HTTP
    response = _fetch_url(url)
    if response is None:
        return None

    headers = dict(response.headers)
    result: Dict[str, Any] = {"url": url}

    # 1. Encabezados de seguridad
    logger.info("")
    logger.info("📋 Verificando encabezados de seguridad...")
    result["security_headers"] = security_headers.check(headers)

    # 2. Certificado TLS
    logger.info("")
    logger.info("🔐 Verificando certificado TLS...")
    result["tls_certificate"] = tls_certificate.check(hostname)

    # 3. Versión de protocolo (TLS version + HTTP/2)
    logger.info("")
    logger.info("📡 Verificando versión de protocolo (TLS/HTTP)...")
    result["protocol_version"] = protocol_version.check(hostname)

    # 4. Información del dominio (WHOIS)
    logger.info("")
    logger.info("🏷️ Consultando información del dominio (WHOIS)...")
    result["domain_info"] = domain_info.check(hostname)

    # 5. Reputación (DNSBL)
    logger.info("")
    logger.info("🛡️ Verificando reputación (DNSBL)...")
    result["reputation"] = reputation.check(hostname)

    # 6. Higiene de cookies
    logger.info("")
    logger.info("🍪 Analizando higiene de cookies...")
    result["cookie_hygiene"] = cookie_hygiene.check(response)

    # 7. Detección de tecnologías
    logger.info("")
    logger.info("⚙️ Detectando tecnologías expuestas...")
    result["technology"] = technology_detection.check(headers)

    return result


def _fetch_url(url: str) -> requests.Response | None:
    """Realiza una solicitud GET al URL de forma no invasiva.

    Usa un User-Agent realista y timeout configurado.
    """
    try:
        response = requests.get(
            url,
            timeout=REQUEST_TIMEOUT,
            headers={"User-Agent": USER_AGENT},
            allow_redirects=True,
            verify=True,
        )
        logger.info(
            f"  ✅ Conexión exitosa — HTTP {response.status_code} "
            f"({len(response.content)} bytes)"
        )
        return response
    except requests.exceptions.SSLError as e:
        logger.error(f"  ❌ Error SSL: {e}")
    except requests.exceptions.ConnectionError as e:
        logger.error(f"  ❌ Error de conexión: {e}")
    except requests.exceptions.Timeout:
        logger.error(f"  ❌ Timeout al conectar ({REQUEST_TIMEOUT}s)")
    except requests.exceptions.RequestException as e:
        logger.error(f"  ❌ Error de solicitud: {e}")
    return None


def _print_summary(results: List[Dict[str, Any]]) -> None:
    """Imprime un resumen ejecutivo de la auditoría en consola."""
    logger.info("")
    logger.info("📊 RESUMEN EJECUTIVO")
    logger.info("─" * 60)

    for site in results:
        url = site["url"]
        logger.info(f"  🌐 {url}")

        # Contar resultados por evaluación
        counters: Dict[str, int] = {"pass": 0, "warn": 0, "fail": 0, "info": 0}

        # Encabezados de seguridad
        for h in site.get("security_headers", []):
            counters[h.get("assessment", "info")] += 1

        # TLS
        tls_assessment = site.get("tls_certificate", {}).get("assessment", "info")
        counters[tls_assessment] += 1

        # Dominio
        domain_assessment = site.get("domain_info", {}).get("assessment", "info")
        counters[domain_assessment] += 1

        # Protocolo
        proto_assessment = site.get("protocol_version", {}).get("assessment", "info")
        counters[proto_assessment] += 1

        # Reputación
        rep_assessment = site.get("reputation", {}).get("assessment", "info")
        counters[rep_assessment] += 1

        # Cookies
        for c in site.get("cookie_hygiene", []):
            counters[c.get("assessment", "info")] += 1

        # Tecnología
        for t in site.get("technology", []):
            counters[t.get("assessment", "info")] += 1

        logger.info(
            f"     ✅ {counters['pass']} correctos  │  "
            f"⚠️ {counters['warn']} advertencias  │  "
            f"❌ {counters['fail']} fallos  │  "
            f"ℹ️ {counters['info']} informativos"
        )

    logger.info("─" * 60)


if __name__ == "__main__":
    main()
