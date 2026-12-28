
from src.asset_enrichment import enrich_asset
from src.user_enrichment import enrich_user
from src.threat_intelligence import enrich_threat


def enrich_event(event):
    """
    Enrich a security event with asset,
    user, and threat intelligence information.
    """

    source_ip = event.get("source_ip")
    username = event.get("username")

    enriched_event = event.copy()

    # Asset enrichment
    if source_ip:
        enriched_event["asset_context"] = enrich_asset(source_ip)

        # Threat intelligence enrichment
        enriched_event["threat_context"] = enrich_threat(source_ip)

    # User enrichment
    if username:
        enriched_event["user_context"] = enrich_user(username)

    return enriched_event
