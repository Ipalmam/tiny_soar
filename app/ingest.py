# BLOQUE 1: Todas son Standard Library (sin espacios entre ellas)
import json
from pathlib import Path
from typing import Dict, Any


def load_alert(file_path: str) -> Dict[str, Any]:
    """
    Lee un archivo JSON de alerta desde el disco y valida que exista.
    """
    path = Path(file_path)
    
    # Validaciones previas
    if not path.exists():
        raise FileNotFoundError(f"CRITICAL: Alert file not found at {path}")
    
    if not path.is_file():
        raise ValueError(f"CRITICAL: Path {path} is not a file")

    # Lectura segura
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
            return data
    except json.JSONDecodeError as e:
        raise ValueError(f"CRITICAL: Invalid JSON in {path}: {e}")