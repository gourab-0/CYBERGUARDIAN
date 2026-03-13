"""
Security Operations Platform - Configuration Management
========================================================

This module provides centralized configuration management for the security operations platform.
Handles environment-specific settings, API configurations, and system parameters.

Author: Security Operations Team
Version: 1.0.0
"""

import os
from pathlib import Path
from typing import Dict, Any, Optional
from dataclasses import dataclass, field
import logging

# Base directory paths
BASE_DIR = Path(__file__).resolve().parent.parent.parent.parent
BACKEND_DIR = BASE_DIR / "backend"
FRONTEND_DIR = BASE_DIR / "frontend"

@dataclass
class DatabaseConfig:
    """Database configuration settings."""
    
    # SQLite for development, can be extended for PostgreSQL/MySQL
    database_url: str = field(default_factory=lambda: f"sqlite:///{BACKEND_DIR}/database/security_platform.db")
    threat_intelligence_db: str = field(default_factory=lambda: f"sqlite:///{BACKEND_DIR}/database/threat_intelligence.db")
    
    # Connection pool settings
    pool_size: int = 10
    max_overflow: int = 20
    pool_timeout: int = 30
    pool_recycle: int = 3600

@dataclass
class SecurityConfig:
    """Security and authentication configuration."""
    
    # JWT settings
    jwt_secret_key: str = field(default_factory=lambda: os.getenv("JWT_SECRET_KEY", "security-ops-platform-secret-key-2024"))
    jwt_access_token_expire_minutes: int = 30
    jwt_refresh_token_expire_days: int = 7
    
    # API security
    api_rate_limit: int = 50
    api_rate_limit_period: str = "hour"
    max_content_length: int = 16 * 1024 * 1024  # 16MB
    
    # Password policies
    min_password_length: int = 8
    require_special_chars: bool = True
    require_numbers: bool = True
    require_uppercase: bool = True
    
    # Session security
    session_timeout_minutes: int = 60
    session_cookie_secure: bool = True
    session_cookie_httponly: bool = True

@dataclass
class ThreatIntelligenceConfig:
    """Threat intelligence and scanning configuration."""
    
    # PhishTank integration
    phishtank_enabled: bool = True
    phishtank_db_path: str = field(default_factory=lambda: f"{BACKEND_DIR}/database/threat_intelligence/phishtank_verified_urls.csv")
    
    # External API configurations
    virustotal_api_key: Optional[str] = field(default_factory=lambda: os.getenv("VIRUSTOTAL_API_KEY"))
    shodan_api_key: Optional[str] = field(default_factory=lambda: os.getenv("SHODAN_API_KEY"))
    censys_api_id: Optional[str] = field(default_factory=lambda: os.getenv("CENSYS_API_ID"))
    censys_api_secret: Optional[str] = field(default_factory=lambda: os.getenv("CENSYS_API_SECRET"))
    
    # Scanning limits and timeouts
    concurrent_scans_limit: int = 5
    scan_timeout_seconds: int = 30
    dns_timeout_seconds: int = 10
    port_scan_timeout_seconds: int = 5
    
    # Threat scoring thresholds
    critical_threat_threshold: int = 70
    high_threat_threshold: int = 40
    medium_threat_threshold: int = 20

@dataclass
class LoggingConfig:
    """Logging configuration settings."""
    
    # Log levels
    log_level: str = field(default_factory=lambda: os.getenv("LOG_LEVEL", "INFO"))
    
    # Log file paths
    app_log_file: str = field(default_factory=lambda: f"{BASE_DIR}/logs/application.log")
    security_log_file: str = field(default_factory=lambda: f"{BASE_DIR}/logs/security.log")
    
    # Log rotation
    max_log_size_mb: int = 50
    backup_count: int = 5

class PlatformConfig:
    """
    Centralized configuration management for the Security Operations Platform.
    
    This class provides a single point of access for all configuration settings
    across the platform components.
    """
    
    def __init__(self):
        """Initialize configuration with environment-specific settings."""
        self._environment = os.getenv("ENVIRONMENT", "development")
        self._debug_mode = os.getenv("DEBUG", "true").lower() == "true"
        
        # Initialize configuration sections
        self.database = DatabaseConfig()
        self.security = SecurityConfig()
        self.threat_intelligence = ThreatIntelligenceConfig()
        self.logging = LoggingConfig()
        
        # Ensure required directories exist
        self._ensure_directories()
    
    @property
    def environment(self) -> str:
        """Get the current environment (development/staging/production)."""
        return self._environment
    
    @property
    def debug_mode(self) -> bool:
        """Check if debug mode is enabled."""
        return self._debug_mode
    
    @property
    def is_production(self) -> bool:
        """Check if running in production environment."""
        return self._environment.lower() == "production"
    
    def _ensure_directories(self) -> None:
        """Create necessary directories if they don't exist."""
        directories = [
            BASE_DIR / "logs",
            BACKEND_DIR / "database",
            BACKEND_DIR / "database" / "threat_intelligence",
        ]
        
        for directory in directories:
            directory.mkdir(parents=True, exist_ok=True)
    
    def get_database_url(self, component: str = "main") -> str:
        """
        Get database URL for specific component.
        
        Args:
            component: Database component (main, threat_intelligence)
            
        Returns:
            Database URL string
        """
        db_urls = {
            "main": self.database.database_url,
            "threat_intelligence": self.database.threat_intelligence_db,
        }
        return db_urls.get(component, self.database.database_url)
    
    def update_from_env(self) -> None:
        """Update configuration from environment variables."""
        # Update API keys if provided in environment
        if virustotal_key := os.getenv("VIRUSTOTAL_API_KEY"):
            self.threat_intelligence.virustotal_api_key = virustotal_key
        
        if shodan_key := os.getenv("SHODAN_API_KEY"):
            self.threat_intelligence.shodan_api_key = shodan_key
        
        if censys_id := os.getenv("CENSYS_API_ID"):
            self.threat_intelligence.censys_api_id = censys_id
        
        if censys_secret := os.getenv("CENSYS_API_SECRET"):
            self.threat_intelligence.censys_api_secret = censys_secret
        
        # Update security settings
        if jwt_secret := os.getenv("JWT_SECRET_KEY"):
            self.security.jwt_secret_key = jwt_secret
    
    def validate_configuration(self) -> bool:
        """
        Validate configuration settings.
        
        Returns:
            True if configuration is valid, False otherwise
        """
        validation_errors = []
        
        # Validate critical settings
        if not self.security.jwt_secret_key:
            validation_errors.append("JWT secret key is required")
        
        if len(self.security.jwt_secret_key) < 32:
            validation_errors.append("JWT secret key should be at least 32 characters")
        
        # Log validation errors
        if validation_errors:
            logger = logging.getLogger(__name__)
            for error in validation_errors:
                logger.error(f"Configuration validation error: {error}")
            return False
        
        return True
    
    def to_dict(self) -> Dict[str, Any]:
        """
        Convert configuration to dictionary format.
        
        Returns:
            Dictionary representation of configuration
        """
        return {
            "environment": self.environment,
            "debug_mode": self.debug_mode,
            "database": {
                "database_url": self.database.database_url,
                "pool_size": self.database.pool_size,
            },
            "security": {
                "api_rate_limit": self.security.api_rate_limit,
                "session_timeout_minutes": self.security.session_timeout_minutes,
            },
            "threat_intelligence": {
                "phishtank_enabled": self.threat_intelligence.phishtank_enabled,
                "concurrent_scans_limit": self.threat_intelligence.concurrent_scans_limit,
            },
        }

# Global configuration instance
config = PlatformConfig()

# Update configuration from environment on module load
config.update_from_env()

# Export commonly used configuration values
DEBUG = config.debug_mode
ENVIRONMENT = config.environment
DATABASE_URL = config.get_database_url()
JWT_SECRET_KEY = config.security.jwt_secret_key
API_RATE_LIMIT = config.security.api_rate_limit
