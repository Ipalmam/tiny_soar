import json
import logging
from pathlib import Path
from typing import Dict, Any, List

from app.models import Incident, Indicator, Risk

logger = logging.getLogger("TINY_SOAR")

#Usamos BASE_DIR para asegurar que se creen dentro del proyecto
BASE_DIR = Path(__file__).resolve().parent.parent

def _normalize_vendor_data(data: Dict, provider: str) -> Dict:
    """
    Traduce los dialectos de cada proveedor a nuestro formato estándar.
    """
    # Valores por defecto
    norm_verdict = "unknown"
    norm_score = 0

    # Lógica específica por proveedor basada en archivos
    if "defender" in provider:
        # Defender usa "reputation" y "score"
        norm_verdict = data.get("reputation", "unknown")
        norm_score = data.get("score", 0)
        
    elif "reversinglabs" in provider:
        # ReversingLabs usa "classification" y "score"
        norm_verdict = data.get("classification", "unknown")
        norm_score = data.get("score", 0)

    elif "anomali" in provider:
        # Anomali usa "risk" y "confidence" (que usaremos como score)
        norm_verdict = data.get("risk", "unknown")
        norm_score = data.get("confidence", 0)

    return {
        "verdict": norm_verdict.lower(),
        "score": norm_score,
        "source": provider
    }

def _load_mock_ti(indicator: Indicator, provider_name: str, base_path_str: str) -> Dict[str, Any]:
    """
    Construye el nombre del archivo basado en el patrón:
    {proveedor}_{tipo}_{valor}.json
    """
    # 1. Limpiar ruta base
    clean_path = base_path_str.replace("file://", "")
    m_path = BASE_DIR / "data" / clean_path

    # 2. Ajustar el tipo de dato para coincidir con el nombre del archivo
    type_map = {
        "ipv4": "ip",
        "domains": "domain",
        "urls": "url",
        "sha256": "sha256"
    }
    file_type = type_map.get(indicator.type, indicator.type)

    # 3. Construir nombre de archivo exacto
    # Ejemplo: defender_ti + _ + domain + _ + bad.example.net + .json
    filename = f"{provider_name}_{file_type}_{indicator.value}.json"
    full_path = m_path / filename

    if full_path.exists():
        try:
            with open(full_path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            logger.warning(f"Failed to read mock {filename}: {e}")
            return None
    
    return None

def _calculate_risk(ti_responses: List[Dict]) -> Risk:
    """
    Unifica la respuesta de varios proveedores en un solo veredicto.
    Prioridad: Malicious > Suspicious > Clean > Unknown
    """
    final_verdict = "unknown"
    max_score = 0
    sources_found = []

    # Jerarquía de severidad para desempatar
    severity_rank = {"malicious": 3, "suspicious": 2, "clean": 1, "unknown": 0}

    for resp in ti_responses:
        v = resp.get("verdict", "unknown")
        s = resp.get("score", 0)
        src = resp.get("source", "unknown")
        
        sources_found.append(src)
        
        # Guardamos el score más alto encontrado
        if s > max_score:
            max_score = s

        # Actualizamos veredicto si este es más grave que el actual
        if severity_rank.get(v, 0) > severity_rank.get(final_verdict, 0):
            final_verdict = v

    return Risk(
        verdict=final_verdict,
        score=max_score,
        sources=sources_found
    )

def enrich_incident(incident: Incident, connectors_config: Dict) -> Incident:
    """
    Recorre los indicadores del incidente y busca info en los mocks configurados.
    """
    providers = connectors_config.get("providers", {})
    
    logger.info(f"Enriching {len(incident.indicators)} indicators...")

    for ioc in incident.indicators:
        if ioc.allowlisted:
            continue

        ti_results = []
        
        # Iterar sobre cada proveedor (defender_ti, reversinglabs, anomali)
        for provider_name, cfg in providers.items():
            base_url = cfg.get("base_url", "")
            
            if base_url.startswith("file://"):
                # Pasamos el nombre del proveedor para construir el nombre del archivo
                raw_data = _load_mock_ti(ioc, provider_name, base_url)
                
                if raw_data:
                    # Normalizamos los datos (reputation vs classification vs risk)
                    normalized = _normalize_vendor_data(raw_data, provider_name)
                    ti_results.append(normalized)
        
        # Calcular Riesgo Unificado si encontramos datos
        if ti_results:
            ioc.risk = _calculate_risk(ti_results)
            logger.info(f"  > IOC {ioc.value} [{ioc.type}] -> {ioc.risk.verdict.upper()} (Score: {ioc.risk.score}) from {ioc.risk.sources}")
        else:
            logger.debug(f"  > IOC {ioc.value} -> No Intelligence found")

    return incident