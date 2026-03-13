"""
Configuration Validation and Initialization
===========================================

This module provides utilities for validating configuration settings,
initializing system components, and ensuring proper setup before application startup.

Author: Security Operations Team
Version: 1.0.0
"""

import os
import sys
import logging
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass
from datetime import datetime

from .settings import config
from .env_loader import env_loader

@dataclass
class ValidationResult:
    """Result of configuration validation."""
    is_valid: bool
    errors: List[str]
    warnings: List[str]
    recommendations: List[str]

@dataclass
class SystemCheck:
    """Individual system check result."""
    name: str
    status: str  # "pass", "fail", "warning"
    message: str
    details: Optional[Dict[str, Any]] = None

class ConfigurationValidator:
    """
    Configuration validator and system initializer.
    
    Validates configuration settings, checks system requirements,
    and provides recommendations for optimal setup.
    """
    
    def __init__(self):
        """Initialize configuration validator."""
        self.logger = logging.getLogger(__name__)
        self._validation_results: List[ValidationResult] = []
        self._system_checks: List[SystemCheck] = []
    
    def validate_complete_configuration(self) -> ValidationResult:
        """
        Perform complete configuration validation.
        
        Returns:
            ValidationResult with overall validation status
        """
        errors = []
        warnings = []
        recommendations = []
        
        # Validate core configuration
        core_result = self._validate_core_configuration()
        errors.extend(core_result.errors)
        warnings.extend(core_result.warnings)
        recommendations.extend(core_result.recommendations)
        
        # Validate security configuration
        security_result = self._validate_security_configuration()
        errors.extend(security_result.errors)
        warnings.extend(security_result.warnings)
        recommendations.extend(security_result.recommendations)
        
        # Validate database configuration
        database_result = self._validate_database_configuration()
        errors.extend(database_result.errors)
        warnings.extend(database_result.warnings)
        recommendations.extend(database_result.recommendations)
        
        # Validate threat intelligence configuration
        threat_intel_result = self._validate_threat_intelligence_configuration()
        errors.extend(threat_intel_result.errors)
        warnings.extend(threat_intel_result.warnings)
        recommendations.extend(threat_intel_result.recommendations)
        
        return ValidationResult(
            is_valid=len(errors) == 0,
            errors=errors,
            warnings=warnings,
            recommendations=recommendations
        )
    
    def _validate_core_configuration(self) -> ValidationResult:
        """Validate core application configuration."""
        errors = []
        warnings = []
        recommendations = []
        
        # Check environment
        if not config.environment:
            errors.append("Environment is not set")
        elif config.environment not in ["development", "staging", "production"]:
            warnings.append(f"Unknown environment: {config.environment}")
        
        # Check debug mode in production
        if config.is_production and config.debug_mode:
            errors.append("Debug mode should not be enabled in production")
        
        # Check logging configuration
        if not config.logging.log_level:
            warnings.append("Log level not set, using default")
        
        # Validate log directories
        log_dir = Path(config.logging.app_log_file).parent
        if not log_dir.exists():
            try:
                log_dir.mkdir(parents=True, exist_ok=True)
                recommendations.append(f"Created log directory: {log_dir}")
            except PermissionError:
                errors.append(f"Cannot create log directory: {log_dir}")
        
        return ValidationResult(
            is_valid=len(errors) == 0,
            errors=errors,
            warnings=warnings,
            recommendations=recommendations
        )
    
    def _validate_security_configuration(self) -> ValidationResult:
        """Validate security configuration."""
        errors = []
        warnings = []
        recommendations = []
        
        # Validate JWT secret key
        if not config.security.jwt_secret_key:
            errors.append("JWT secret key is required")
        elif len(config.security.jwt_secret_key) < 32:
            errors.append("JWT secret key should be at least 32 characters long")
        elif config.security.jwt_secret_key == "security-ops-platform-secret-key-2024":
            warnings.append("Using default JWT secret key - change this in production")
        
        # Validate session security
        if config.is_production and not config.security.session_cookie_secure:
            warnings.append("Session cookies should be secure in production")
        
        # Validate rate limiting
        if config.security.api_rate_limit <= 0:
            errors.append("API rate limit must be positive")
        elif config.security.api_rate_limit > 1000:
            warnings.append("High API rate limit might impact performance")
        
        # Password policy validation
        if config.security.min_password_length < 8:
            warnings.append("Minimum password length should be at least 8 characters")
        
        return ValidationResult(
            is_valid=len(errors) == 0,
            errors=errors,
            warnings=warnings,
            recommendations=recommendations
        )
    
    def _validate_database_configuration(self) -> ValidationResult:
        """Validate database configuration."""
        errors = []
        warnings = []
        recommendations = []
        
        # Check database URLs
        for component in ["main", "threat_intelligence"]:
            db_url = config.get_database_url(component)
            if not db_url:
                errors.append(f"Database URL for {component} is not set")
            elif db_url.startswith("sqlite://"):
                # Validate SQLite database paths
                db_path = db_url.replace("sqlite:///", "")
                db_dir = Path(db_path).parent
                if not db_dir.exists():
                    try:
                        db_dir.mkdir(parents=True, exist_ok=True)
                        recommendations.append(f"Created database directory: {db_dir}")
                    except PermissionError:
                        errors.append(f"Cannot create database directory: {db_dir}")
        
        # Connection pool validation
        if config.database.pool_size <= 0:
            warnings.append("Database pool size should be positive")
        elif config.database.pool_size > 50:
            warnings.append("Large database pool size might consume excessive resources")
        
        return ValidationResult(
            is_valid=len(errors) == 0,
            errors=errors,
            warnings=warnings,
            recommendations=recommendations
        )
    
    def _validate_threat_intelligence_configuration(self) -> ValidationResult:
        """Validate threat intelligence configuration."""
        errors = []
        warnings = []
        recommendations = []
        
        # Check PhishTank configuration
        if config.threat_intelligence.phishtank_enabled:
            phishtank_path = Path(config.threat_intelligence.phishtank_db_path)
            if not phishtank_path.exists():
                warnings.append(f"PhishTank database file not found: {phishtank_path}")
                recommendations.append("Download PhishTank database for enhanced phishing detection")
        
        # Validate API keys (optional but recommended)
        api_keys = {
            "VirusTotal": config.threat_intelligence.virustotal_api_key,
            "Shodan": config.threat_intelligence.shodan_api_key,
            "Censys": config.threat_intelligence.censys_api_id,
        }
        
        missing_keys = [name for name, key in api_keys.items() if not key]
        if missing_keys:
            recommendations.append(f"Consider adding API keys for: {', '.join(missing_keys)}")
        
        # Validate timeout settings
        if config.threat_intelligence.scan_timeout_seconds <= 0:
            errors.append("Scan timeout must be positive")
        elif config.threat_intelligence.scan_timeout_seconds > 300:
            warnings.append("Very high scan timeout might impact user experience")
        
        return ValidationResult(
            is_valid=len(errors) == 0,
            errors=errors,
            warnings=warnings,
            recommendations=recommendations
        )
    
    def perform_system_checks(self) -> List[SystemCheck]:
        """
        Perform system-level checks.
        
        Returns:
            List of system check results
        """
        checks = []
        
        # Check Python version
        python_version = sys.version_info
        if python_version < (3, 8):
            checks.append(SystemCheck(
                name="Python Version",
                status="fail",
                message=f"Python 3.8+ required, found {python_version.major}.{python_version.minor}"
            ))
        else:
            checks.append(SystemCheck(
                name="Python Version",
                status="pass",
                message=f"Python {python_version.major}.{python_version.minor}.{python_version.micro}"
            ))
        
        # Check disk space
        checks.extend(self._check_disk_space())
        
        # Check memory
        checks.extend(self._check_memory())
        
        # Check network connectivity
        checks.extend(self._check_network())
        
        # Check file permissions
        checks.extend(self._check_permissions())
        
        self._system_checks = checks
        return checks
    
    def _check_disk_space(self) -> List[SystemCheck]:
        """Check available disk space."""
        checks = []
        
        try:
            import shutil
            
            # Check space for main directory
            total, used, free = shutil.disk_usage(Path(__file__).resolve().parent.parent.parent.parent)
            free_gb = free / (1024**3)
            
            if free_gb < 1.0:
                checks.append(SystemCheck(
                    name="Disk Space",
                    status="fail",
                    message=f"Low disk space: {free_gb:.1f} GB available",
                    details={"free_space_gb": free_gb, "total_gb": total / (1024**3)}
                ))
            elif free_gb < 5.0:
                checks.append(SystemCheck(
                    name="Disk Space",
                    status="warning",
                    message=f"Limited disk space: {free_gb:.1f} GB available",
                    details={"free_space_gb": free_gb, "total_gb": total / (1024**3)}
                ))
            else:
                checks.append(SystemCheck(
                    name="Disk Space",
                    status="pass",
                    message=f"Sufficient disk space: {free_gb:.1f} GB available",
                    details={"free_space_gb": free_gb, "total_gb": total / (1024**3)}
                ))
        
        except Exception as e:
            checks.append(SystemCheck(
                name="Disk Space",
                status="warning",
                message=f"Could not check disk space: {e}"
            ))
        
        return checks
    
    def _check_memory(self) -> List[SystemCheck]:
        """Check available memory."""
        checks = []
        
        try:
            import psutil
            
            memory = psutil.virtual_memory()
            available_gb = memory.available / (1024**3)
            
            if available_gb < 0.5:
                checks.append(SystemCheck(
                    name="Memory",
                    status="fail",
                    message=f"Low memory: {available_gb:.1f} GB available",
                    details={"available_gb": available_gb, "total_gb": memory.total / (1024**3)}
                ))
            elif available_gb < 2.0:
                checks.append(SystemCheck(
                    name="Memory",
                    status="warning",
                    message=f"Limited memory: {available_gb:.1f} GB available",
                    details={"available_gb": available_gb, "total_gb": memory.total / (1024**3)}
                ))
            else:
                checks.append(SystemCheck(
                    name="Memory",
                    status="pass",
                    message=f"Sufficient memory: {available_gb:.1f} GB available",
                    details={"available_gb": available_gb, "total_gb": memory.total / (1024**3)}
                ))
        
        except ImportError:
            checks.append(SystemCheck(
                name="Memory",
                status="warning",
                message="psutil not available - cannot check memory usage"
            ))
        except Exception as e:
            checks.append(SystemCheck(
                name="Memory",
                status="warning",
                message=f"Could not check memory: {e}"
            ))
        
        return checks
    
    def _check_network(self) -> List[SystemCheck]:
        """Check network connectivity."""
        checks = []
        
        try:
            import socket
            
            # Test DNS resolution
            socket.gethostbyname("google.com")
            checks.append(SystemCheck(
                name="Network Connectivity",
                status="pass",
                message="Network connectivity available"
            ))
        
        except socket.gaierror:
            checks.append(SystemCheck(
                name="Network Connectivity",
                status="warning",
                message="Limited network connectivity - some features may not work"
            ))
        except Exception as e:
            checks.append(SystemCheck(
                name="Network Connectivity",
                status="warning",
                message=f"Could not check network: {e}"
            ))
        
        return checks
    
    def _check_permissions(self) -> List[SystemCheck]:
        """Check file system permissions."""
        checks = []
        
        # Check write permissions for key directories
        base_dir = Path(__file__).resolve().parent.parent.parent.parent
        directories_to_check = [
            base_dir / "logs",
            base_dir / "backend" / "database",
        ]
        
        permission_issues = []
        
        for directory in directories_to_check:
            try:
                # Create directory if it doesn't exist
                directory.mkdir(parents=True, exist_ok=True)
                
                # Test write permission
                test_file = directory / "test_permission.tmp"
                with open(test_file, 'w') as f:
                    f.write("test")
                test_file.unlink()  # Remove test file
                
            except PermissionError:
                permission_issues.append(str(directory))
            except Exception as e:
                self.logger.debug(f"Permission check failed for {directory}: {e}")
        
        if permission_issues:
            checks.append(SystemCheck(
                name="File Permissions",
                status="fail",
                message=f"Write permission denied for: {', '.join(permission_issues)}",
                details={"failed_directories": permission_issues}
            ))
        else:
            checks.append(SystemCheck(
                name="File Permissions",
                status="pass",
                message="All required directories are writable"
            ))
        
        return checks
    
    def generate_validation_report(self) -> str:
        """
        Generate a comprehensive validation report.
        
        Returns:
            Formatted validation report as string
        """
        validation_result = self.validate_complete_configuration()
        system_checks = self.perform_system_checks()
        
        report = []
        report.append("=" * 60)
        report.append("SECURITY OPERATIONS PLATFORM - CONFIGURATION REPORT")
        report.append("=" * 60)
        report.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report.append(f"Environment: {config.environment}")
        report.append(f"Debug Mode: {config.debug_mode}")
        report.append("")
        
        # Configuration validation section
        report.append("CONFIGURATION VALIDATION")
        report.append("-" * 25)
        
        if validation_result.is_valid:
            report.append("✅ Configuration is valid")
        else:
            report.append("❌ Configuration has errors")
        
        if validation_result.errors:
            report.append("\nERRORS:")
            for error in validation_result.errors:
                report.append(f"  ❌ {error}")
        
        if validation_result.warnings:
            report.append("\nWARNINGS:")
            for warning in validation_result.warnings:
                report.append(f"  ⚠️  {warning}")
        
        if validation_result.recommendations:
            report.append("\nRECOMMENDATIONS:")
            for recommendation in validation_result.recommendations:
                report.append(f"  💡 {recommendation}")
        
        # System checks section
        report.append("\n\nSYSTEM CHECKS")
        report.append("-" * 13)
        
        for check in system_checks:
            if check.status == "pass":
                report.append(f"✅ {check.name}: {check.message}")
            elif check.status == "warning":
                report.append(f"⚠️  {check.name}: {check.message}")
            else:  # fail
                report.append(f"❌ {check.name}: {check.message}")
        
        # Configuration summary
        report.append("\n\nCONFIGURATION SUMMARY")
        report.append("-" * 20)
        
        config_summary = config.to_dict()
        report.append(f"Database URL: {config_summary['database']['database_url']}")
        
        report.append("\n" + "=" * 60)
        
        return "\n".join(report)
    
    def initialize_system(self) -> bool:
        """
        Initialize system components and validate configuration.
        
        Returns:
            True if initialization successful, False otherwise
        """
        try:
            self.logger.info("Initializing Security Operations Platform...")
            
            # Load environment configuration
            env_loader.load_environment_files(config.environment)
            self.logger.info("Environment configuration loaded")
            
            # Validate configuration
            validation_result = self.validate_complete_configuration()
            
            if not validation_result.is_valid:
                self.logger.error("Configuration validation failed:")
                for error in validation_result.errors:
                    self.logger.error(f"  - {error}")
                return False
            
            # Log warnings if any
            for warning in validation_result.warnings:
                self.logger.warning(warning)
            
            # Perform system checks
            system_checks = self.perform_system_checks()
            
            failed_checks = [check for check in system_checks if check.status == "fail"]
            if failed_checks:
                self.logger.error("Critical system checks failed:")
                for check in failed_checks:
                    self.logger.error(f"  - {check.name}: {check.message}")
                return False
            
            self.logger.info("System initialization completed successfully")
            return True
            
        except Exception as e:
            self.logger.error(f"System initialization failed: {e}")
            return False

# Global validator instance
validator = ConfigurationValidator()
