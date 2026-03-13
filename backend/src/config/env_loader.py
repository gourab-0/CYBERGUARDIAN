"""
Environment Configuration Loader
================================

This module provides utilities for loading environment variables and configuration files.
Supports multiple environment file formats and secure environment variable handling.

Author: Security Operations Team
Version: 1.0.0
"""

import os
import sys
from pathlib import Path
from typing import Dict, Any, Optional, Union
import logging
from dataclasses import dataclass

@dataclass
class EnvironmentFile:
    """Represents an environment configuration file."""
    path: Path
    priority: int
    description: str
    exists: bool = False

class EnvironmentLoader:
    """
    Environment configuration loader with support for multiple sources.
    
    Loads configuration from:
    1. System environment variables
    2. .env files (development)
    3. .env.local files (local overrides)
    4. .env.production files (production)
    5. .env.staging files (staging)
    """
    
    def __init__(self, base_path: Optional[Union[str, Path]] = None):
        """
        Initialize environment loader.
        
        Args:
            base_path: Base directory to search for .env files
        """
        self.base_path = Path(base_path) if base_path else Path(__file__).resolve().parent.parent.parent
        self.logger = logging.getLogger(__name__)
        self._loaded_variables: Dict[str, str] = {}
        self._env_files: list[EnvironmentFile] = []
        
        # Define environment files in priority order (lowest to highest)
        self._discover_env_files()
    
    def _discover_env_files(self) -> None:
        """Discover available environment files."""
        env_files_config = [
            # Global .env file (lowest priority)
            {"filename": ".env", "priority": 1, "description": "Global environment configuration"},
            
            # Environment-specific files
            {"filename": ".env.development", "priority": 2, "description": "Development environment"},
            {"filename": ".env.staging", "priority": 3, "description": "Staging environment"},
            {"filename": ".env.production", "priority": 4, "description": "Production environment"},
            
            # Local override files (highest priority)
            {"filename": ".env.local", "priority": 5, "description": "Local environment overrides"},
            {"filename": ".env.development.local", "priority": 6, "description": "Local development overrides"},
            {"filename": ".env.staging.local", "priority": 7, "description": "Local staging overrides"},
            {"filename": ".env.production.local", "priority": 8, "description": "Local production overrides"},
        ]
        
        for config in env_files_config:
            file_path = self.base_path / config["filename"]
            env_file = EnvironmentFile(
                path=file_path,
                priority=config["priority"],
                description=config["description"],
                exists=file_path.exists()
            )
            self._env_files.append(env_file)
    
    def load_environment_files(self, environment: Optional[str] = None) -> Dict[str, str]:
        """
        Load environment variables from .env files.
        
        Args:
            environment: Target environment (development, staging, production)
            
        Returns:
            Dictionary of loaded environment variables
        """
        current_env = environment or os.getenv("ENVIRONMENT", "development").lower()
        loaded_vars = {}
        
        # Sort files by priority
        sorted_files = sorted(self._env_files, key=lambda x: x.priority)
        
        for env_file in sorted_files:
            if not env_file.exists:
                continue
            
            # Skip environment-specific files that don't match current environment
            filename = env_file.path.name
            if any(env in filename for env in ["development", "staging", "production"]):
                if current_env not in filename:
                    continue
            
            try:
                file_vars = self._parse_env_file(env_file.path)
                loaded_vars.update(file_vars)
                self.logger.info(f"Loaded {len(file_vars)} variables from {env_file.path.name}")
            except Exception as e:
                self.logger.error(f"Error loading {env_file.path.name}: {e}")
        
        # Store loaded variables
        self._loaded_variables.update(loaded_vars)
        
        # Set in os.environ (system environment variables take precedence)
        for key, value in loaded_vars.items():
            if key not in os.environ:
                os.environ[key] = value
        
        return loaded_vars
    
    def _parse_env_file(self, file_path: Path) -> Dict[str, str]:
        """
        Parse a .env file and return variables as dictionary.
        
        Args:
            file_path: Path to the .env file
            
        Returns:
            Dictionary of environment variables
        """
        variables = {}
        
        try:
            with open(file_path, 'r', encoding='utf-8') as file:
                for line_number, line in enumerate(file, 1):
                    line = line.strip()
                    
                    # Skip empty lines and comments
                    if not line or line.startswith('#'):
                        continue
                    
                    # Parse KEY=VALUE format
                    if '=' not in line:
                        self.logger.warning(f"Invalid line format in {file_path}:{line_number}: {line}")
                        continue
                    
                    key, value = line.split('=', 1)
                    key = key.strip()
                    value = value.strip()
                    
                    # Remove quotes if present
                    if value.startswith('"') and value.endswith('"'):
                        value = value[1:-1]
                    elif value.startswith("'") and value.endswith("'"):
                        value = value[1:-1]
                    
                    # Handle escaped characters
                    value = value.replace('\\n', '\n').replace('\\t', '\t')
                    
                    variables[key] = value
        
        except Exception as e:
            self.logger.error(f"Error parsing {file_path}: {e}")
            raise
        
        return variables
    
    def get_variable(self, key: str, default: Any = None, required: bool = False, var_type: type = str) -> Any:
        """
        Get environment variable with type conversion and validation.
        
        Args:
            key: Environment variable name
            default: Default value if variable not found
            required: Whether the variable is required
            var_type: Type to convert the variable to
            
        Returns:
            Environment variable value
            
        Raises:
            ValueError: If required variable is missing or type conversion fails
        """
        value = os.getenv(key)
        
        if value is None:
            if required:
                raise ValueError(f"Required environment variable '{key}' is not set")
            return default
        
        # Type conversion
        try:
            if var_type == bool:
                return value.lower() in ('true', '1', 'yes', 'on')
            elif var_type == int:
                return int(value)
            elif var_type == float:
                return float(value)
            elif var_type == list:
                return [item.strip() for item in value.split(',') if item.strip()]
            else:
                return var_type(value)
        except (ValueError, TypeError) as e:
            self.logger.error(f"Type conversion failed for {key}={value} to {var_type}: {e}")
            if required:
                raise ValueError(f"Invalid value for required variable '{key}': {value}")
            return default
    
    def validate_required_variables(self, required_vars: list[str]) -> bool:
        """
        Validate that all required environment variables are set.
        
        Args:
            required_vars: List of required variable names
            
        Returns:
            True if all required variables are set, False otherwise
        """
        missing_vars = []
        
        for var in required_vars:
            if not os.getenv(var):
                missing_vars.append(var)
        
        if missing_vars:
            self.logger.error(f"Missing required environment variables: {missing_vars}")
            return False
        
        return True
    
    def create_example_env_file(self, output_path: Optional[Path] = None) -> Path:
        """
        Create an example .env file with common configuration variables.
        
        Args:
            output_path: Path for the example file
            
        Returns:
            Path to the created example file
        """
        if output_path is None:
            output_path = self.base_path / ".env.example"
        
        example_content = """# Security Operations Platform - Environment Configuration
# ========================================================
# Copy this file to .env and customize the values for your environment

# Environment Settings
ENVIRONMENT=development
DEBUG=true
LOG_LEVEL=INFO

# Security Configuration
JWT_SECRET_KEY=your-super-secret-jwt-key-at-least-32-characters-long

# External API Keys (Optional)
# Get your API keys from respective services
VIRUSTOTAL_API_KEY=your-virustotal-api-key
SHODAN_API_KEY=your-shodan-api-key
CENSYS_API_ID=your-censys-api-id
CENSYS_API_SECRET=your-censys-api-secret

# Database Configuration (Optional - defaults to SQLite)
# DATABASE_URL=sqlite:///./security_platform.db
# DATABASE_URL=postgresql://username:password@localhost:5432/security_db
# DATABASE_URL=mysql+pymysql://username:password@localhost:3306/security_db

# Rate Limiting
API_RATE_LIMIT=50
API_RATE_LIMIT_PERIOD=hour

# Monitoring and Alerting
SYSTEM_MONITORING_ENABLED=true
ALERT_EMAIL_ENABLED=false
LOG_RETENTION_DAYS=90

# Email Configuration (for alerts)
# SMTP_HOST=smtp.gmail.com
# SMTP_PORT=587
# SMTP_USERNAME=your-email@gmail.com
# SMTP_PASSWORD=your-app-password
# SMTP_USE_TLS=true

# Advanced Security Settings
SESSION_TIMEOUT_MINUTES=60
MAX_CONTENT_LENGTH=16777216
PASSWORD_MIN_LENGTH=8

# Scanning Configuration
CONCURRENT_SCANS_LIMIT=5
SCAN_TIMEOUT_SECONDS=30
DNS_TIMEOUT_SECONDS=10
PORT_SCAN_TIMEOUT_SECONDS=5

# Threat Intelligence
PHISHTANK_ENABLED=true
CRITICAL_THREAT_THRESHOLD=70
HIGH_THREAT_THRESHOLD=40
MEDIUM_THREAT_THRESHOLD=20
"""
        
        try:
            with open(output_path, 'w', encoding='utf-8') as file:
                file.write(example_content)
            
            self.logger.info(f"Created example environment file: {output_path}")
            return output_path
        except Exception as e:
            self.logger.error(f"Error creating example file: {e}")
            raise
    
    def get_configuration_summary(self) -> Dict[str, Any]:
        """
        Get summary of current configuration state.
        
        Returns:
            Dictionary with configuration summary
        """
        env_files_status = []
        for env_file in self._env_files:
            env_files_status.append({
                "filename": env_file.path.name,
                "exists": env_file.exists,
                "priority": env_file.priority,
                "description": env_file.description
            })
        
        return {
            "base_path": str(self.base_path),
            "environment": os.getenv("ENVIRONMENT", "development"),
            "debug_mode": os.getenv("DEBUG", "true").lower() == "true",
            "env_files": env_files_status,
            "loaded_variables_count": len(self._loaded_variables),
            "system_env_variables_count": len(os.environ),
        }

# Global environment loader instance
env_loader = EnvironmentLoader()

# Convenience functions for common operations
def load_env(environment: Optional[str] = None) -> Dict[str, str]:
    """Load environment variables from .env files."""
    return env_loader.load_environment_files(environment)

def get_env(key: str, default: Any = None, required: bool = False, var_type: type = str) -> Any:
    """Get environment variable with type conversion."""
    return env_loader.get_variable(key, default, required, var_type)

def validate_env(required_vars: list[str]) -> bool:
    """Validate required environment variables."""
    return env_loader.validate_required_variables(required_vars)

def create_env_example(output_path: Optional[Path] = None) -> Path:
    """Create example .env file."""
    return env_loader.create_example_env_file(output_path)
