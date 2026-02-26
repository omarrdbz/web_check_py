# reputation.py — Verificador de reputación del dominio.
# Consulta listas DNSBL para identificar si la IP del servidor
# está en listas negras de spam o malware.
# NO utiliza VirusTotal.

import ipaddress
import logging
from typing import Any, Dict, List

import dns.resolver
import dns.reversename

from config import DNSBL_SERVERS

logger = logging.getLogger(__name__)


def check(domain: str) -> Dict[str, Any]:
    """Verifica la reputación del dominio mediante DNSBL.

    Args:
        domain: nombre de dominio a consultar.

    Returns:
        Diccionario con resultados de cada lista DNSBL y evaluación general.
    """
    result: Dict[str, Any] = {
        "ip_addresses": [],
        "dnsbl_results": [],
        "listed_count": 0,
        "total_checked": 0,
        "assessment": "pass",
        "detail": "",
    }

    # Resolver IPs del dominio
    ips = _resolve_ips(domain)
    if not ips:
        result["assessment"] = "warn"
        result["detail"] = "No se pudieron resolver las IPs del dominio"
        logger.warning(f"  ⚠️ Reputación: {result['detail']}")
        return result

    result["ip_addresses"] = ips
    logger.info(f"  🔍 IPs resueltas: {', '.join(ips)}")

    # Consultar cada IP contra las listas DNSBL
    dnsbl_results: List[Dict[str, Any]] = []
    listed_count = 0

    for ip in ips:
        for dnsbl in DNSBL_SERVERS:
            is_listed = _check_dnsbl(ip, dnsbl)
            dnsbl_results.append({
                "ip": ip,
                "dnsbl": dnsbl,
                "listed": is_listed,
            })
            if is_listed:
                listed_count += 1
                logger.warning(f"  🚨 {ip} listada en {dnsbl}")

    result["dnsbl_results"] = dnsbl_results
    result["listed_count"] = listed_count
    result["total_checked"] = len(dnsbl_results)

    # Evaluación general
    if listed_count == 0:
        result["assessment"] = "pass"
        result["detail"] = (
            f"No aparece en ninguna de las {len(DNSBL_SERVERS)} listas DNSBL consultadas"
        )
    elif listed_count <= 2:
        result["assessment"] = "warn"
        result["detail"] = (
            f"Aparece en {listed_count} lista(s) DNSBL — revisar manualmente"
        )
    else:
        result["assessment"] = "fail"
        result["detail"] = (
            f"Aparece en {listed_count} listas DNSBL — riesgo elevado"
        )

    icon = {"pass": "✅", "warn": "⚠️", "fail": "❌"}.get(result["assessment"], "❌")
    logger.info(f"  {icon} Reputación: {result['detail']}")

    return result


def _resolve_ips(domain: str) -> List[str]:
    """Resuelve las direcciones IPv4 del dominio."""
    try:
        answers = dns.resolver.resolve(domain, "A")
        return [rdata.address for rdata in answers]
    except Exception as e:
        logger.debug(f"Error resolviendo IPs para {domain}: {e}")
        return []


def _check_dnsbl(ip: str, dnsbl: str) -> bool:
    """Consulta si una IP está en una lista DNSBL específica.

    Se invierte la IP y se consulta como subdominio de la lista DNSBL.
    Si hay respuesta A, la IP está listada.
    """
    try:
        # Validar que sea una IP válida
        addr = ipaddress.ip_address(ip)
        if addr.version != 4:
            return False

        # Invertir octetos para la consulta DNSBL
        reversed_ip = ".".join(reversed(ip.split(".")))
        query = f"{reversed_ip}.{dnsbl}"

        dns.resolver.resolve(query, "A")
        return True  # Si hay respuesta, está listada

    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return False  # No listada
    except dns.resolver.LifetimeTimeout:
        logger.debug(f"Timeout consultando {dnsbl} para {ip}")
        return False
    except Exception as e:
        logger.debug(f"Error consultando {dnsbl} para {ip}: {e}")
        return False
