#!/usr/bin/env python3
"""
Security Operations Platform - Main Application
===============================================

Main application entry point with integrated configuration management,
system initialization, and proper error handling.

Author: Security Operations Team
Version: 1.0.0
"""

import sys
import os
import logging
from pathlib import Path

# Add src to Python path
src_path = Path(__file__).resolve().parent
sys.path.insert(0, str(src_path))

try:
    from config.settings import config
    from config.config_validator import validator
    from config.env_loader import env_loader
except ImportError as e:
    print(f"Error importing configuration modules: {e}")
    print("Please ensure all required dependencies are installed.")
    sys.exit(1)

def setup_logging():
    """Configure application logging."""
    # Create logs directory if it doesn't exist
    log_dir = Path(__file__).resolve().parent.parent.parent / "logs"
    log_dir.mkdir(exist_ok=True)
    
    # Configure logging
    log_format = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    
    # Console handler
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)
    console_formatter = logging.Formatter(log_format)
    console_handler.setFormatter(console_formatter)
    
    # File handler
    file_handler = logging.FileHandler(log_dir / "application.log")
    file_handler.setLevel(logging.DEBUG if config.debug_mode else logging.INFO)
    file_formatter = logging.Formatter(log_format)
    file_handler.setFormatter(file_formatter)
    
    # Configure root logger
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.DEBUG if config.debug_mode else logging.INFO)
    root_logger.addHandler(console_handler)
    root_logger.addHandler(file_handler)
    
    return logging.getLogger(__name__)

def initialize_application():
    """
    Initialize the Security Operations Platform application.
    
    Returns:
        Tuple of (success: bool, logger: Logger)
    """
    # Setup logging first
    logger = setup_logging()
    
    try:
        logger.info("=" * 60)
        logger.info("SECURITY OPERATIONS PLATFORM STARTING UP")
        logger.info("=" * 60)
        logger.info(f"Environment: {config.environment}")
        logger.info(f"Debug Mode: {config.debug_mode}")
        
        # Load environment configuration
        logger.info("Loading environment configuration...")
        env_vars_loaded = env_loader.load_environment_files(config.environment)
        logger.info(f"Loaded {len(env_vars_loaded)} environment variables")
        
        # Initialize and validate system
        logger.info("Initializing and validating system...")
        if not validator.initialize_system():
            logger.error("System initialization failed")
            return False, logger
        
        # Validate configuration
        logger.info("Validating configuration...")
        validation_result = validator.validate_complete_configuration()
        
        if not validation_result.is_valid:
            logger.error("Configuration validation failed:")
            for error in validation_result.errors:
                logger.error(f"  - {error}")
            return False, logger
        
        # Log warnings if any
        for warning in validation_result.warnings:
            logger.warning(warning)
        
        # Log recommendations if any
        for recommendation in validation_result.recommendations:
            logger.info(f"Recommendation: {recommendation}")
        
        # Perform system checks
        logger.info("Performing system checks...")
        system_checks = validator.perform_system_checks()
        
        failed_checks = [check for check in system_checks if check.status == "fail"]
        warning_checks = [check for check in system_checks if check.status == "warning"]
        
        if failed_checks:
            logger.error(f"{len(failed_checks)} critical system checks failed:")
            for check in failed_checks:
                logger.error(f"  - {check.name}: {check.message}")
            return False, logger
        
        if warning_checks:
            logger.warning(f"{len(warning_checks)} system checks have warnings:")
            for check in warning_checks:
                logger.warning(f"  - {check.name}: {check.message}")
        
        logger.info("✅ Application initialization completed successfully")
        return True, logger
        
    except Exception as e:
        if 'logger' in locals():
            logger.error(f"Application initialization failed: {e}", exc_info=True)
        else:
            print(f"Critical error during initialization: {e}")
        return False, logger if 'logger' in locals() else None

def create_flask_app():
    """
    Create and configure Flask application.
    
    Returns:
        Configured Flask app instance
    """
    try:
        from flask import Flask
        from flask_cors import CORS
        
        # Create Flask app
        app = Flask(__name__)
        
        # Configure Flask app from our config
        app.config.update({
            'DEBUG': config.debug_mode,
            'SECRET_KEY': config.security.jwt_secret_key,
            'MAX_CONTENT_LENGTH': config.security.max_content_length,
            'JSON_SORT_KEYS': False,
        })
        
        # Enable CORS for development
        if config.debug_mode:
            CORS(app)
        
        # Import and register routes/blueprints
        try:
            # Try to import existing app routes
            sys.path.append(str(Path(__file__).resolve().parent.parent))
            from app import app as existing_app
            return existing_app
        except ImportError:
            # Create basic routes if app.py doesn't exist
            logger = logging.getLogger(__name__)
            logger.warning("No existing Flask app found, creating basic app")
            
            @app.route('/health')
            def health_check():
                return {
                    'status': 'healthy',
                    'environment': config.environment,
                    'version': '1.0.0'
                }
            
            @app.route('/config/status')
            def config_status():
                return {
                    'environment': config.environment,
                    'debug_mode': config.debug_mode,
                    'admin_panel_enabled': config.admin_panel.admin_panel_enabled,
                    'phishtank_enabled': config.threat_intelligence.phishtank_enabled,
                }
            
            return app
    
    except ImportError:
        logger = logging.getLogger(__name__)
        logger.error("Flask not available - cannot create web application")
        return None

def run_flask_development_server():
    """Run Flask development server with proper configuration."""
    success, logger = initialize_application()
    
    if not success:
        logger.error("Cannot start application due to initialization failures")
        sys.exit(1)
    
    # Create Flask app
    app = create_flask_app()
    if not app:
        logger.error("Cannot create Flask application")
        sys.exit(1)
    
    # Get server configuration
    host = os.getenv('BACKEND_HOST', '127.0.0.1')
    port = int(os.getenv('BACKEND_PORT', '5000'))
    
    logger.info(f"Starting Flask development server on {host}:{port}")
    logger.info(f"Debug mode: {config.debug_mode}")
    logger.info("Press Ctrl+C to stop the server")
    
    try:
        app.run(
            host=host,
            port=port,
            debug=config.debug_mode,
            use_reloader=config.debug_mode
        )
    except KeyboardInterrupt:
        logger.info("Server stopped by user")
    except Exception as e:
        logger.error(f"Server error: {e}")
        sys.exit(1)

def run_production_server():
    """Run production server using Gunicorn or similar."""
    success, logger = initialize_application()
    
    if not success:
        logger.error("Cannot start application due to initialization failures")
        sys.exit(1)
    
    if config.debug_mode:
        logger.warning("Debug mode is enabled in production - this is not recommended")
    
    # Create Flask app
    app = create_flask_app()
    if not app:
        logger.error("Cannot create Flask application")
        sys.exit(1)
    
    logger.info("Production server setup completed")
    logger.info("Use a production WSGI server like Gunicorn to serve the application")
    
    return app

def main():
    """Main application entry point."""
    import argparse
    
    parser = argparse.ArgumentParser(
        description="Security Operations Platform",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument(
        '--mode',
        choices=['dev', 'production', 'validate', 'config'],
        default='dev',
        help='Application mode'
    )
    
    parser.add_argument(
        '--host',
        default='127.0.0.1',
        help='Host to bind to'
    )
    
    parser.add_argument(
        '--port',
        type=int,
        default=5000,
        help='Port to bind to'
    )
    
    args = parser.parse_args()
    
    # Set environment variables from arguments
    os.environ['BACKEND_HOST'] = args.host
    os.environ['BACKEND_PORT'] = str(args.port)
    
    if args.mode == 'validate':
        # Validate configuration only
        success, logger = initialize_application()
        if success:
            logger.info("✅ Configuration validation passed")
            print("\n" + validator.generate_validation_report())
        else:
            logger.error("❌ Configuration validation failed")
            sys.exit(1)
    
    elif args.mode == 'config':
        # Show configuration summary
        success, logger = initialize_application()
        if success:
            logger.info("Configuration Summary:")
            config_summary = config.to_dict()
            import json
            print(json.dumps(config_summary, indent=2, default=str))
        else:
            logger.error("Cannot show configuration due to initialization failures")
            sys.exit(1)
    
    elif args.mode == 'dev':
        # Development mode
        run_flask_development_server()
    
    elif args.mode == 'production':
        # Production mode
        app = run_production_server()
        print("Production app created. Use a WSGI server to serve it.")
        return app

if __name__ == '__main__':
    main()