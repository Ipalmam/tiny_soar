import logging
from typing import Dict, List, Any
from app.models import Incident, TriageResult

logger = logging.getLogger("TINY_SOAR")

def _check_allowlist(incident: Incident, allowlist_cfg: Dict) -> None:
    """
    Marca los indicadores como 'allowlisted' si aparecen en el YAML.
    """
    wl_indicators = allowlist_cfg.get("indicators", {})
    
    # 1. Chequear Indicadores
    for ioc in incident.indicators:
        # Buscamos en la lista correspondiente a su tipo (ipv4, domains, etc.)
        allowed_values = wl_indicators.get(ioc.type, [])
        if ioc.value in allowed_values:
            ioc.allowlisted = True
            logger.info(f"  > IOC {ioc.value} is allowlisted. Penalty applied.")

def _calculate_severity(incident: Incident) -> int:
    """
    Calcula el score numérico (0-100) basado en reglas deterministas.
    """
    score = 0
    tags = []

    # --- 1. Base Severity por Tipo de Alerta ---
    # Malware=70, Phishing=60, Beaconing=65, CredentialAccess=75, C2=80
    base_scores = {
        "Malware": 70,
        "Phishing": 60,
        "Beaconing": 65,
        "CredentialAccess": 75,
        "C2": 80
    }
    alert_type = incident.source_alert.get("type", "Unknown")
    score = base_scores.get(alert_type, 40) # Fallback 40
    logger.debug(f"Base score for {alert_type}: {score}")

    # --- 2. Intel Boosts (Enriquecimiento) ---
    # +20 si hay al menos un Malicious
    # +10 si hay al menos un Suspicious
    has_malicious = any(i.risk.verdict == 'malicious' for i in incident.indicators)
    has_suspicious = any(i.risk.verdict == 'suspicious' for i in incident.indicators)

    if has_malicious:
        score += 20
        logger.debug("Applied boost: Malicious IOC found (+20)")
    elif has_suspicious:
        score += 10
        logger.debug("Applied boost: Suspicious IOC found (+10)")

    # +5 por cada IOC extra flageado (cap +20)
    flagged_iocs = [i for i in incident.indicators if i.risk.verdict in ['malicious', 'suspicious']]
    if len(flagged_iocs) > 1:
        extra_count = len(flagged_iocs) - 1
        boost = min(extra_count * 5, 20) # Cap de 20
        score += boost
        logger.debug(f"Applied boost: {extra_count} extra flagged IOCs (+{boost})")

    # --- 3. Allowlist Suppression ---
    # Si un IOC está en whitelist, restamos 25
    for ioc in incident.indicators:
        if ioc.allowlisted:
            score -= 25
            tags.append("allowlisted_ioc")

    # Clamping (Asegurar que esté entre 0 y 100)
    score = max(0, min(100, score))
    
    return score


def _get_mitre_techniques(alert_type: str, mitre_map: Dict) -> List[str]:
    """Mapea el tipo de alerta a técnicas MITRE."""
    mapping = mitre_map.get("types", {})
    defaults = mitre_map.get("defaults", ["T1000"])
    
    return mapping.get(alert_type, defaults)


def triage_incident(incident: Incident, allowlist_cfg: Dict, mitre_map: Dict) -> Incident:
    logger.info("Triaging incident...")
    
    # 1. Verificar Allowlist
    _check_allowlist(incident, allowlist_cfg)
    
    # Check especial: Si TODOS los indicadores son allowlisted -> Severity 0
    all_allowlisted = all(i.allowlisted for i in incident.indicators) and len(incident.indicators) > 0
    
    if all_allowlisted:
        severity = 0
        is_suppressed = True
        bucket = "Suppressed"
        logger.info("Incident SUPPRESSED: All indicators are allowlisted.")
    else:
        # 2. Calcular Severidad
        severity = _calculate_severity(incident)
        is_suppressed = False
        
        # 3. Asignar Bucket
        if severity >= 90: bucket = "Critical"
        elif severity >= 70: bucket = "High"
        elif severity >= 40: bucket = "Medium"
        else: bucket = "Low"

    # 4. MITRE Mapping
    alert_type = incident.source_alert.get("type", "Unknown")
    techniques = _get_mitre_techniques(alert_type, mitre_map)

    # Construir resultado
    incident.triage = TriageResult(
        severity=severity,
        bucket=bucket,
        tags=["auto_triaged"],
        suppressed=is_suppressed
    )
    incident.mitre = {"techniques": techniques}

    logger.info(f"Triage Complete. Severity: {severity} ({bucket}) | MITRE: {techniques}")
    return incident