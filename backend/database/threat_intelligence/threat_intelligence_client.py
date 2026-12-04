"""Thin adapter for the PhishTank analyzer used by the Flask API."""

try:
    from .phishtank_analyzer import PhishTankAnalyzer
except ImportError:
    from phishtank_analyzer import PhishTankAnalyzer


class ThreatIntelligenceClient:
    """Expose only the PhishTank state consumed by ``backend/app.py``."""

    def __init__(self):
        self.phishtank = PhishTankAnalyzer()
        self.phishtank_enabled = bool(self.phishtank.url_blacklist)
