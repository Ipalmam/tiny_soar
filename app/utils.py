import logging
from typing import Any, Dict

import yaml

logger = logging.getLogger("TINY_SOAR")

def load_yaml(path: str) -> Dict[str, Any]:
    """Carga un archivo YAML de forma segura y retorna un diccionario."""
    try:
        with open(path, 'r') as f:
            return yaml.safe_load(f)
    except FileNotFoundError:
        logger.warning(f"Config file {path} not found. Using defaults.")
        return {}
    except yaml.YAMLError as e:
        raise ValueError(f"Error parsing YAML file {path}: {e}")