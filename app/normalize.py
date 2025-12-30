from typing import Dict, List, Any

from app.models import Incident, Asset, Indicator


def _parse_indicators(indicators_raw: Dict[str, List[str]]) -> List[Indicator]:
    normalized_list = []
    
    # Iteramos sobre ipv4, domains, urls, sha256
    for i_type, values in indicators_raw.items():
        for value in values:
            if value: 
                normalized_list.append(
                    Indicator(type=i_type, value=value)
                )
    return normalized_list



def normalize_alert(alert_data: Dict[str, Any]) -> Incident:
    # 1. Extraer Asset
    raw_asset = alert_data.get("asset", {})
    asset = Asset(
        device_id=raw_asset.get("device_id"),
        hostname=raw_asset.get("hostname"),
        ip=raw_asset.get("ip")
    )

    # 2. Extraer e Normalizar Indicadores
    raw_indicators = alert_data.get("indicators", {})
    indicators = _parse_indicators(raw_indicators)

    # 3. Construir Incidente
    incident = Incident(
        incident_id=alert_data.get("alert_id", "unknown"),
        source_alert=alert_data, 
        asset=asset,
        indicators=indicators
    )
    
    return incident