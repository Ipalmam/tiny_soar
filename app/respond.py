import logging
import datetime
from pathlib import Path
import json

from jinja2 import Environment, FileSystemLoader

from app.models import Incident, Action

logger = logging.getLogger("TINY_SOAR")
BASE_DIR = Path(__file__).resolve().parent.parent

def _simulate_isolation(incident: Incident):
    """
    Escribe una línea en isolation.log simulando el bloqueo del dispositivo.
    """
    # Lógica de decisión: Severity >= 70 y tener Device ID
    if incident.triage.severity < 70:
        logger.info("Severity below 70. Skipping isolation.")
        return

    if incident.triage.suppressed:
        logger.info("Incident suppressed. Skipping isolation.")
        return

    device_id = incident.asset.device_id
    if not device_id:
        logger.warning("No Device ID found. Cannot isolate.")
        return

    # Simular la ejecución de la acción (Isolation)
    ts = datetime.datetime.now().isoformat()
    log_line = f"{ts} isolate device_id={device_id} incident={incident.incident_id} result=isolated\n"
    
    log_path = BASE_DIR / "out" / "isolation.log"
    
    # --- MEJORA: Manejo de errores en I/O ---
    try:
        with open(log_path, "a") as f:
            f.write(log_line)
        
        # Registrar acción en el objeto incidente solo si se pudo escribir el log
        action = Action(
            type="isolate",
            target=f"device:{device_id}",
            result="isolated",
            ts=ts
        )
        incident.actions.append(action)
        logger.info(f"ACTION TAKEN: Device {device_id} isolated.")
        
    except Exception as e:
        logger.error(f"Failed to write isolation log: {e}")

def _write_json_output(incident: Incident):
    """Guarda el objeto incidente completo como JSON."""
    out_path = BASE_DIR / "out" / "incidents" / f"{incident.incident_id}.json"
    
    # --- MEJORA: Manejo de errores en I/O ---
    try:
        with open(out_path, "w", encoding='utf-8') as f:
            # Usamos incident.to_dict() y default=str para fechas
            json.dump(incident.to_dict(), f, indent=2, default=str)
        
        logger.info(f"JSON report saved to {out_path}")
    except Exception as e:
        logger.error(f"Failed to save JSON report to {out_path}: {e}")

def _generate_markdown_summary(incident: Incident):
    """Renderiza el reporte usando Jinja2."""
    template_dir = BASE_DIR / "templates"
    out_path = BASE_DIR / "out" / "summaries" / f"{incident.incident_id}.md"

    # Configurar Jinja2
    env = Environment(loader=FileSystemLoader(str(template_dir)))
    try:
        template = env.get_template("summary.md.j2")
        content = template.render(incident=incident)
        
        with open(out_path, "w", encoding='utf-8') as f:
            f.write(content)
            
        logger.info(f"Markdown summary saved to {out_path}")
    except Exception as e:
        logger.error(f"Failed to generate Markdown summary: {e}")

def generate_response(incident: Incident):
    logger.info("Generating response...")
    
    # 1. Ejecutar acciones activas (Aislamiento)
    _simulate_isolation(incident)
    
    # 2. Generar reportes finales
    _write_json_output(incident)
    _generate_markdown_summary(incident)