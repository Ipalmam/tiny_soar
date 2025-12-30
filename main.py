import argparse
import sys
import logging
from pathlib import Path

from app.utils import load_yaml
from app.ingest import load_alert
from app.normalize import normalize_alert
from app.enrich import enrich_incident
from app.triage import triage_incident
from app.respond import generate_response

# Configuración básica de Logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%H:%M:%S'
)
logger = logging.getLogger("TINY_SOAR")

BASE_DIR = Path(__file__).resolve().parent  #Esto asegura que encuentre 'config' y 'data' sin importar desde dónde se ejecute.

def setup_output_dirs():
    """Crea las carpetas de salida requeridas si no existen."""
    #Usamos BASE_DIR para asegurar que se creen dentro del proyecto
    dirs = [
        BASE_DIR / "out" / "incidents",
        BASE_DIR / "out" / "summaries"
    ]
    for d in dirs:
        d.mkdir(parents=True, exist_ok=True)

def main():
    parser = argparse.ArgumentParser(description="Tiny SOAR Pipeline Challenge")
    parser.add_argument("alert_path", help="Path to the alert JSON file")
    args = parser.parse_args()

    try:
        # --- PASO 0: Setup ---
        logger.info("--- Starting Tiny SOAR Pipeline ---")
        setup_output_dirs()
        
        # Cargar configuraciones usando rutas absolutas
        config_path = BASE_DIR / "config"
        
        mitre_map = load_yaml(config_path / "mitre_map.yml")
        allowlist = load_yaml(config_path / "allowlists.yml")
        connectors = load_yaml(config_path / "connectors.yml")
        logger.info("Configurations loaded successfully.")

        # --- PASO 1: Ingesta ---
        logger.info(f"Ingesting alert from: {args.alert_path}")
        raw_alert = load_alert(args.alert_path)

        # --- PASO 2: Normalización ---
        incident = normalize_alert(raw_alert)
        logger.info(f"Normalized Incident ID: {incident.incident_id}")
        logger.info(f"Found {len(incident.indicators)} indicators.")

        # --- PASO 3: Enriquecimiento (TODO) ---
        logger.info("Enriching IOCs...")
        incident = enrich_incident(incident, connectors)

        # --- PASO 4: Triage ---
        logger.info("Triaging incident...")
        incident = triage_incident(incident, allowlist, mitre_map)

        # --- PASO 5: Respuesta (TODO) ---
        logger.info("Generating response...")
        generate_response(incident)
        
        # --- VERIFICACIÓN TEMPORAL ---
        print("\n[DEBUG] Incident Object Dump:")
        print(incident)
        print("\n")

        logger.info("Pipeline finished successfully (Dry Run).")

    except Exception as e:
        # Usamos 'exception' en lugar de 'error' para ver el traceback completo si falla
        logger.exception("Pipeline failed execution")
        sys.exit(1)

if __name__ == "__main__":
    main()