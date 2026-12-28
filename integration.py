
import sys
import json
import importlib.util
from pathlib import Path

# -----------------------------------------
# PROJECT PATHS
# -----------------------------------------

BASE_DIR = Path(__file__).resolve().parent

CORRELATION_DIR = BASE_DIR / "correlation-engine"
THREAT_ENRICHMENT_DIR = BASE_DIR / "threat-enrichment"

# -----------------------------------------
# LOAD CORRELATION ENGINE
# -----------------------------------------

correlation_file = CORRELATION_DIR / "correlation_engine.py"

spec = importlib.util.spec_from_file_location(
    "correlation_engine",
    correlation_file
)

correlation_engine = importlib.util.module_from_spec(spec)
spec.loader.exec_module(correlation_engine)

# -----------------------------------------
# LOAD THREAT ENRICHMENT MODULE
# -----------------------------------------

sys.path.insert(0, str(THREAT_ENRICHMENT_DIR))

from src.enrichment import enrich_event

# -----------------------------------------
# INTEGRATION PIPELINE
# -----------------------------------------

def run_integration():

    print("=" * 50)
    print(" SOC PLATFORM - INTEGRATION STARTED")
    print("=" * 50)

    # Step 1: Load sample events
    events = correlation_engine.load_events()

    print("\nIncoming events:", len(events))

    # Step 2: Detect incidents
    incidents = correlation_engine.detect_multiple_failed_logins(
        events
    )

    print("Detected incidents:", len(incidents))

    # Step 3: Enrich detected incidents
    enriched_incidents = []

    for incident in incidents:
        enriched = enrich_event(incident)
        enriched_incidents.append(enriched)

    # Step 4: Display results
    print("\nENRICHED INCIDENT RESULTS")
    print("=" * 50)

    if not enriched_incidents:
        print("No incidents detected.")
    else:
        for index, incident in enumerate(enriched_incidents, 1):
            print(f"\nIncident {index}")
            print(json.dumps(incident, indent=4))

    # Step 5: Save integration output
    output_file = BASE_DIR / "enriched_incidents.json"

    with open(output_file, "w", encoding="utf-8") as file:
        json.dump(enriched_incidents, file, indent=4)

    print("\nOutput saved to:", output_file)
    print("\nINTEGRATION COMPLETED")


if __name__ == "__main__":
    run_integration()
