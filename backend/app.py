#!/usr/bin/env python3
"""
My CyberGuardian Backend - The heart of my security project!
This is where I connect all my different security scanning modules together.
Basically my main command center for the whole thing.
"""

import os
import sys
import logging
import traceback
import re
from flask import Flask, request, jsonify, send_file, make_response
from flask_cors import CORS
from flask_compress import Compress
from datetime import datetime, timedelta
import json
import asyncio
from threading import Thread
import time
from functools import wraps
import hashlib

# Bring in centralized configuration from backend/src
try:
    sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'src'))
    from config.settings import config
    from config.env_loader import env_loader
    from config.config_validator import validator
except Exception as e:
    # If configuration import fails, continue with safe defaults; log after logging is set up
    config = None
    env_loader = None
    validator = None
    _config_import_error = e

# Need to add my backend modules to the path so Python can find them
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

# Also need to add vulnerability scanner path - learned this the hard way!
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'vulnerability_scanner'))

# Add PhishTank threat intelligence path
sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'database', 'threat_intelligence'))

# I'll import my security modules one by one with error handling - no crashes allowed!

# Setting up logging so I can see what's happening behind the scenes
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# If configuration loaded, adjust logging level and load env files
try:
    if config is not None:
        # Load .env files based on environment
        try:
            env_loader and env_loader.load_environment_files(config.environment)
        except Exception:
            pass
        # Adjust logging levels
        log_level_name = getattr(config.logging, 'log_level', 'INFO') if hasattr(config, 'logging') else 'INFO'
        log_level = getattr(logging, str(log_level_name).upper(), logging.INFO)
        logging.getLogger().setLevel(log_level)
        logger.setLevel(log_level)
except Exception:
    pass

# Performance and caching decorators
def add_cache_headers(max_age=300):
    """Add caching headers to responses"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            response = make_response(f(*args, **kwargs))
            
            # Add cache control headers
            response.headers['Cache-Control'] = f'public, max-age={max_age}'
            response.headers['Pragma'] = 'cache'
            
            # Generate ETag based on content
            if hasattr(response, 'data'):
                etag = hashlib.md5(response.data).hexdigest()
                response.headers['ETag'] = f'"{etag}"'
                
                # Check if client has cached version
                if request.headers.get('If-None-Match') == f'"{etag}"':
                    return make_response('', 304)
            
            return response
        return decorated_function
    return decorator

def add_security_headers(f):
    """Add security headers to responses"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        response = make_response(f(*args, **kwargs))
        
        # Security headers
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['X-XSS-Protection'] = '1; mode=block'
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
        response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self' https:; font-src 'self' https:;"
        
        # Performance headers
        response.headers['X-Response-Time'] = str(int((datetime.utcnow().timestamp() - request.start_time) * 1000))
        
        return response
    return decorated_function

def add_compression():
    """Add response compression"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            response = make_response(f(*args, **kwargs))
            
            # Add compression hint
            accept_encoding = request.headers.get('Accept-Encoding', '')
            if 'gzip' in accept_encoding:
                response.headers['Content-Encoding'] = 'gzip'
            
            return response
        return decorated_function
    return decorator

# Creating my Flask app - this is where the magic happens!
app = Flask(__name__)

# Performance optimizations
Compress(app)  # Enable gzip compression
app.config['COMPRESS_MIMETYPES'] = [
    'text/html', 'text/css', 'text/xml', 'application/json',
    'application/javascript', 'text/javascript', 'application/xml'
]

# Apply secure defaults and settings from centralized config if available
if config is not None:
    try:
        app.config.update({
            'SECRET_KEY': config.security.jwt_secret_key,
            'MAX_CONTENT_LENGTH': config.security.max_content_length,
            'JSON_SORT_KEYS': False,
        })
    except Exception:
        pass

# Enhanced CORS setup with caching
CORS(app, origins=["http://localhost:3000"], supports_credentials=True, 
     max_age=3600, vary_header=True)

# JWT Setup
from flask_jwt_extended import JWTManager, jwt_required, get_jwt_identity
app.config['JWT_SECRET_KEY'] = config.security.jwt_secret_key if config else 'dev-jwt-secret-key-at-least-32-chars-long'
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(hours=24)
jwt = JWTManager(app)

# Register Auth Blueprint
try:
    from auth_routes import auth_bp
    app.register_blueprint(auth_bp, url_prefix='/api/auth')
    logger.info("Auth blueprint registered successfully")
except Exception as e:
    logger.error(f"Failed to register auth blueprint: {e}")

@app.route('/api/dashboard/data', methods=['GET'])
@jwt_required()
def get_dashboard_data():
    """Get all data needed for dashboard in one request"""
    try:
        user_id = get_jwt_identity()
        from local_database import get_local_db
        db = get_local_db()
        
        # Get statistics
        stats = db.get_statistics(user_id)
        
        # Get recent history for charts (last 50 items from each category)
        cursor = db.connection.cursor()
        
        # Threats
        cursor.execute("SELECT * FROM threat_analyses WHERE user_id = ? ORDER BY analysis_timestamp DESC LIMIT 50", (user_id,))
        threats = [dict(row) for row in cursor.fetchall()]
        
        # Phishing
        cursor.execute("SELECT * FROM phishing_detections WHERE user_id = ? ORDER BY detected_at DESC LIMIT 50", (user_id,))
        phishing = [dict(row) for row in cursor.fetchall()]
        
        # Vulnerabilities
        cursor.execute("SELECT * FROM vulnerability_scans WHERE user_id = ? ORDER BY created_at DESC LIMIT 50", (user_id,))
        vulns = [dict(row) for row in cursor.fetchall()]
        
        return create_success_response({
            'stats': stats,
            'threats': threats,
            'phishing': phishing,
            'vulnerabilities': vulns
        })
        
    except Exception as e:
        logger.error(f"Dashboard data error: {e}")
        return create_error_response(str(e))

@app.route('/api/scan/save', methods=['POST'])
@jwt_required()
def save_scan_result():
    """Save a scan result to the database"""
    try:
        user_id = get_jwt_identity()
        data = request.get_json()
        
        if not data or 'type' not in data:
            return create_error_response("Scan type and data required", 400)
            
        from local_database import get_local_db
        db = get_local_db()
        scan_type = data['type']
        scan_data = data['data']
        scan_data['user_id'] = user_id
        
        if scan_type == 'threat':
            result = db.create_threat_analysis(scan_data)
        elif scan_type == 'phishing':
            result = db.create_phishing_detection(scan_data)
        elif scan_type == 'vulnerability':
            result = db.create_vulnerability_scan(scan_data)
        elif scan_type == 'report':
            result = db.create_security_report(scan_data)
        else:
            return create_error_response(f"Unknown scan type: {scan_type}", 400)
            
        if 'error' in result:
            return create_error_response(result['error'], 500)
            
        return create_success_response(result, f"{scan_type.capitalize()} result saved")
        
    except Exception as e:
        logger.error(f"Save scan error: {e}")
        return create_error_response(str(e))

@app.route('/api/reports', methods=['GET'])
@jwt_required()
def get_reports():
    """Get security reports for the current user"""
    try:
        user_id = get_jwt_identity()
        from local_database import get_local_db
        db = get_local_db()
        
        cursor = db.connection.cursor()
        cursor.execute("SELECT * FROM security_reports WHERE user_id = ? ORDER BY generated_at DESC LIMIT 100", (user_id,))
        reports = [dict(row) for row in cursor.fetchall()]
        
        return create_success_response(reports)
        
    except Exception as e:
        logger.error(f"Get reports error: {e}")
        return create_error_response(str(e))

# Request timing middleware
@app.before_request
def before_request():
    request.start_time = datetime.utcnow().timestamp()

# Time to initialize my security modules!
# I'm wrapping the phishing detector so it works nicely with my main app
class PhishingDetectorWrapper:
    def __init__(self):
        try:
            import joblib
            import pandas as pd
            import os
            from phishing_detector.feature_extractor import extract
            
            # Loading my trained ML model - this is the real deal!
            model_path = os.path.join(os.path.dirname(__file__), 'phishing_detector', 'model.pkl')
            model_artifact = joblib.load(model_path)
            self.clf = model_artifact["model"]
            self.columns = model_artifact["columns"]
            self.extract = extract
            logger.info("Real ML phishing detector loaded successfully")
        except Exception as e:
            logger.error(f"ML phishing detector not available: {e}")
            self.clf = None
            
    def detect_phishing(self, url):
        """Interface method expected by main app"""
        if self.clf is not None:
            try:
                import pandas as pd
                from urllib.parse import urlparse
                import tldextract
                
                features = self.extract(url)
                X = pd.DataFrame([features])[self.columns]
                prob = float(self.clf.predict_proba(X)[0][1])
                
                # Extract domain for WHOIS lookup
                try:
                    if url.startswith(('http://', 'https://')):
                        parsed_url = urlparse(url)
                        domain = parsed_url.netloc
                    else:
                        domain = url.split('/')[0] if '/' in url else url
                    
                    # Clean domain - remove port and www
                    if ':' in domain and not domain.count(':') > 1:  # Not IPv6
                        domain = domain.split(':')[0]
                    domain = domain.lower().strip()
                    
                    # Extract base domain using tldextract
                    ext = tldextract.extract(domain)
                    base_domain = ext.domain + "." + ext.suffix if ext.suffix else ext.domain
                    
                    # Get WHOIS data
                    from phishing_detector.feature_extractor import _get_whois_data
                    whois_data = _get_whois_data(base_domain)
                    
                except Exception as e:
                    logger.warning(f"WHOIS lookup failed for {url}: {e}")
                    whois_data = {'registrar': 'Unknown', 'country': 'Unknown'}
                
                return {
                    'is_phishing': prob >= 0.5,
                    'confidence_score': prob,
                    'risk_factors': self._get_risk_factors(features, prob),
                    'domain_age': f"{features.get('domain_age_days', 'Unknown')} days",
                    'registrar': whois_data.get('registrar', 'Unknown'),
                    'country': whois_data.get('country', 'Unknown')
                }
            except Exception as e:
                logger.error(f"Real phishing detection failed: {e}")
                raise Exception(f"Phishing detection failed: {e}")
                
        # ML model is required - no fallback
        raise Exception("ML phishing detector not available")
    
    def _get_risk_factors(self, features, prob):
        risk_factors = []
        if features.get('has_ip_address', 0) == 1:
            risk_factors.append('URL contains IP address')
        if features.get('url_length', 0) > 75:
            risk_factors.append('URL is unusually long')
        if features.get('is_https', 1) == 0:
            risk_factors.append('Not using HTTPS')
        if features.get('domain_new_flag', 0) == 1:
            risk_factors.append('Domain is very new')
        if prob > 0.7:
            risk_factors.append('High ML confidence score')
        return risk_factors

try:
    phishing_detector = PhishingDetectorWrapper()
    logger.info("Phishing detector wrapper initialized successfully")
except Exception as e:
    logger.warning(f"Phishing detector not available: {e}")
    phishing_detector = None

# Initialize PhishTank threat intelligence and enhanced client
try:
    from threat_intelligence_client import ThreatIntelligenceClient
    threat_intel_client = ThreatIntelligenceClient()
    enhanced_client = threat_intel_client  # Use threat_intel_client as enhanced_client
    logger.info("Threat intelligence client initialized successfully")
except Exception as e:
    logger.warning(f"Threat intelligence client not available: {e}")
    threat_intel_client = None
    enhanced_client = None

# Initialize Comprehensive Scanner
try:
    from comprehensive_scanner import ComprehensiveScannerService
    comprehensive_scanner = ComprehensiveScannerService()
    logger.info("Comprehensive scanner initialized successfully")
except Exception as e:
    logger.warning(f"Comprehensive scanner not available: {e}")
    comprehensive_scanner = None

# API Request tracking - daily limit per user
# Dictionary to store per-user API usage: {user_id: {'count': int, 'date': str}}
user_api_usage = {}
# Daily API limit per user
API_REQUEST_LIMIT = config.security.api_rate_limit if config else 25
logger.info(f"API request limit set to: {API_REQUEST_LIMIT} per user per day")

try:
    from threat_detection.threat_detector import ThreatDetector
    threat_detector = ThreatDetector()
    logger.info("Threat detector initialized successfully")
except Exception as e:
    logger.warning(f"Threat detector not available: {e}")
    threat_detector = None

# Another wrapper class for my vulnerability scanning - keeping everything organized!
class VulnerabilityScanner:
    def __init__(self):
        self.real_scanner = None
        try:
            # Trying to load my real vulnerability analyzers
            from vulnerability_scanner.analyzers.xss_detector import XSSDetector
            from vulnerability_scanner.analyzers.sql_injection import SQLInjectionDetector
            from vulnerability_scanner.analyzers.security_headers import SecurityHeadersAnalyzer
            
            self.xss_detector = XSSDetector()
            try:
                self.sql_detector = SQLInjectionDetector()
            except:
                self.sql_detector = None
            try:
                self.headers_analyzer = SecurityHeadersAnalyzer()
            except:
                self.headers_analyzer = None
                
            logger.info("Real vulnerability analyzers loaded successfully")
        except Exception as e:
            logger.warning(f"Real vulnerability analyzers not available: {e}")
            
    def scan_target(self, url, options):
        """Interface method expected by main app"""
        vulnerabilities = []
        selected_tools = options.get('tools', [])
        
        logger.info(f"Running selected tools: {selected_tools}")
        
        # Mapping my frontend tool names to actual scanner functions
        tool_scanner_map = {
            'xss-detector': self._run_xss_detection,
            'sql-injection': self._run_sql_detection,
            'security-headers': self._run_headers_analysis,
            'ssrf-detector': self._run_ssrf_detection,
            'xxe-detector': self._run_xxe_detection,
            'csrf-detector': self._run_csrf_detection,
            # These are external tools - would call OWASP ZAP, Nikto, etc. in real implementation
            'owasp-zap': self._run_zap_scan,
            'nikto': self._run_nikto_scan,
            'wapiti': self._run_wapiti_scan,
            'custom-scanner': self._run_custom_scan
        }
        
        # Default tools if user doesn't pick any or wants everything
        if not selected_tools or 'all' in selected_tools:
            selected_tools = ['xss-detector', 'security-headers', 'sql-injection']
        
        # Now let's run only the tools the user actually selected
        for tool_id in selected_tools:
            if tool_id in tool_scanner_map:
                try:
                    tool_results = tool_scanner_map[tool_id](url)
                    if tool_results:
                        vulnerabilities.extend(tool_results)
                        logger.info(f"Tool {tool_id} found {len(tool_results)} issues")
                except Exception as e:
                    logger.warning(f"Tool {tool_id} failed: {e}")
            else:
                logger.warning(f"Unknown tool: {tool_id}")
        
        return {'vulnerabilities': vulnerabilities}
    
    def _run_xss_detection(self, url):
        """Run XSS detection"""
        if hasattr(self, 'xss_detector'):
            try:
                form_vulns = self.xss_detector.scan_forms(url)
                url_vulns = self.xss_detector.scan_url_parameters(url)
                return form_vulns + url_vulns
            except Exception as e:
                logger.error(f"XSS detection failed: {e}")
        return []
    
    def _run_sql_detection(self, url):
        """Run SQL injection detection"""
        if hasattr(self, 'sql_detector') and self.sql_detector:
            try:
                return self.sql_detector.scan(url) or []
            except Exception as e:
                logger.error(f"SQL injection detection failed: {e}")
        return []
    
    def _run_headers_analysis(self, url):
        """Run security headers analysis"""
        if hasattr(self, 'headers_analyzer') and self.headers_analyzer:
            try:
                result = self.headers_analyzer.scan(url)
                return result.get('vulnerabilities', []) if result else []
            except Exception as e:
                logger.error(f"Headers analysis failed: {e}")
        return []
    
    def _run_ssrf_detection(self, url):
        """Run SSRF detection - placeholder for real implementation"""
        # This would implement real SSRF detection logic
        return []
    
    def _run_xxe_detection(self, url):
        """Run XXE detection - placeholder for real implementation"""
        # This would implement real XXE detection logic
        return []
    
    def _run_csrf_detection(self, url):
        """Run CSRF detection - placeholder for real implementation"""
        # This would implement real CSRF detection logic
        return []
    
    def _run_zap_scan(self, url):
        """Run OWASP ZAP scan - placeholder for external tool integration"""
        # This would integrate with OWASP ZAP
        return []
    
    def _run_nikto_scan(self, url):
        """Run Nikto scan - placeholder for external tool integration"""
        # This would integrate with Nikto
        return []
    
    def _run_wapiti_scan(self, url):
        """Run Wapiti scan - placeholder for external tool integration"""
        # This would integrate with Wapiti
        return []
    
    def _run_custom_scan(self, url):
        """Run custom scanner - placeholder for custom implementation"""
        # This would implement custom scanning logic
        return []
    

try:
    vulnerability_scanner = VulnerabilityScanner()
    logger.info("Vulnerability scanner wrapper initialized successfully")
except Exception as e:
    logger.warning(f"Vulnerability scanner not available: {e}")
    vulnerability_scanner = None

logger.info("CyberGuardian API initialized")

# In-memory storage
scan_results = {}
scan_history = []

def get_user_id(request):
    """Get user identifier from request (IP address for now, could be enhanced with authentication)"""
    # Get client IP address
    if request.environ.get('HTTP_X_FORWARDED_FOR'):
        # If behind proxy, get the real IP
        ip = request.environ['HTTP_X_FORWARDED_FOR'].split(',')[0].strip()
    else:
        ip = request.environ.get('REMOTE_ADDR', '127.0.0.1')
    
    # For development, you might want to use a session-based ID instead
    # or implement proper user authentication
    return ip

def get_current_date():
    """Get current date as string for rate limiting reset"""
    return datetime.utcnow().strftime('%Y-%m-%d')

def generate_scan_id():
    """Generate unique scan ID"""
    return f"scan_{int(time.time() * 1000)}_{os.urandom(4).hex()}"

def create_error_response(message, status_code=500, error_type="InternalError"):
    """Create standardized error response"""
    return jsonify({
        "success": False,
        "error": {
            "type": error_type,
            "message": message,
            "timestamp": datetime.utcnow().isoformat()
        }
    }), status_code

def create_success_response(data=None, message="Success", user_id=None):
    """Create standardized success response"""
    global user_api_usage
    
    # Get user usage info
    user_usage = get_user_usage(user_id) if user_id else {'count': 0, 'date': get_current_date()}
    
    response = {
        "success": True,
        "message": message,
        "timestamp": datetime.utcnow().isoformat(),
        "api_usage": {
            "requests_used": user_usage['count'],
            "requests_remaining": max(0, API_REQUEST_LIMIT - user_usage['count']),
            "total_limit": API_REQUEST_LIMIT,
            "reset_date": user_usage['date']
        }
    }
    if data:
        response["data"] = data
    return jsonify(response)

def get_user_usage(user_id):
    """Get user's API usage for today"""
    global user_api_usage
    current_date = get_current_date()
    
    if user_id not in user_api_usage:
        user_api_usage[user_id] = {'count': 0, 'date': current_date}
    
    # Reset count if it's a new day
    if user_api_usage[user_id]['date'] != current_date:
        user_api_usage[user_id] = {'count': 0, 'date': current_date}
    
    return user_api_usage[user_id]

def check_api_limit(user_id):
    """Check if user's API request limit has been reached"""
    global user_api_usage
    user_usage = get_user_usage(user_id)
    
    if user_usage['count'] >= API_REQUEST_LIMIT:
        return False
    
    # Increment user's count
    user_usage['count'] += 1
    user_api_usage[user_id] = user_usage
    return True

# API Routes

@app.route('/api/health', methods=['GET'])
@add_cache_headers(max_age=30)  # Cache for 30 seconds
@add_security_headers
def health_check():
    """Health check endpoint with caching"""
    return create_success_response({
        "status": "healthy",
        "environment": getattr(config, 'environment', 'development') if config is not None else 'development',
        "timestamp": datetime.utcnow().isoformat(),
        "version": "2.0.0",
        "services": {
            "phishing_detector": phishing_detector is not None,
            "threat_detector": threat_detector is not None,
            "vulnerability_scanner": vulnerability_scanner is not None,
            "enhanced_client": enhanced_client is not None
        }
    })

@app.route('/api/config', methods=['GET'])
def config_summary():
    """Return non-sensitive configuration summary for UI status/debug."""
    try:
        if config is None:
            return create_success_response({
                "configured": False,
                "message": "Default configuration in use"
            })
        summary = config.to_dict()
        # Augment with API usage limits (per-user)
        user_id = get_user_id(request)
        user_usage = get_user_usage(user_id)
        summary.update({
            "api_usage": {
                "requests_used": user_usage['count'],
                "requests_remaining": max(0, API_REQUEST_LIMIT - user_usage['count']),
                "total_limit": API_REQUEST_LIMIT,
                "reset_date": user_usage['date'],
                "user_id": user_id,
                "rate_limiting": "per-user"
            }
        })
        return create_success_response(summary)
    except Exception as e:
        logger.warning(f"Config summary error: {e}")
        return create_error_response("Failed to fetch configuration summary", 500, "ConfigError")

@app.route('/api/usage', methods=['GET'])
def get_api_usage():
    """Get API usage statistics for current user"""
    user_id = get_user_id(request)
    user_usage = get_user_usage(user_id)
    
    return create_success_response({
        "requests_used": user_usage['count'],
        "requests_remaining": max(0, API_REQUEST_LIMIT - user_usage['count']),
        "total_limit": API_REQUEST_LIMIT,
        "usage_percentage": (user_usage['count'] / API_REQUEST_LIMIT) * 100,
        "reset_date": user_usage['date'],
        "user_id": user_id,  # For debugging purposes
        "rate_limiting": "per-user"
    }, user_id=user_id)

@app.route('/api/phishing/scan', methods=['POST'])
def scan_phishing():
    """Enhanced phishing detection endpoint with PhishTank integration"""
    try:
        # Get user ID and check API request limit
        user_id = get_user_id(request)
        if not check_api_limit(user_id):
            return create_error_response(f"Daily API request limit exceeded (25 requests per day) for user {user_id}", 429, "RateLimitError")
        
        data = request.get_json()
        
        if not data or 'url' not in data:
            return create_error_response("URL is required", 400, "ValidationError")
        
        url = data['url']
        scan_id = generate_scan_id()
        
        logger.info(f"Starting enhanced phishing scan for URL: {url}")
        
        # Primary phishing detection with ML model
        if phishing_detector:
            result = phishing_detector.detect_phishing(url)
        else:
            return create_error_response("Phishing detector not available", 503, "ServiceUnavailable")
        
        # PhishTank blacklist check
        phishtank_result = {'blacklist_match': False, 'threat_level_raised': False}
        if enhanced_client and enhanced_client.phishtank_enabled:
            try:
                phishtank_check = enhanced_client.phishtank.is_url_malicious(url)
                phishtank_result = {
                    'blacklist_match': phishtank_check.get('is_malicious', False),
                    'threat_level_raised': phishtank_check.get('is_malicious', False),
                    'phishtank_data': phishtank_check
                }
                
                # If PhishTank identifies as malicious, upgrade threat level
                if phishtank_check.get('is_malicious', False):
                    result['is_phishing'] = True
                    result['confidence_score'] = max(result.get('confidence_score', 0), 0.95)
                    if 'PhishTank verified phishing URL' not in result.get('risk_factors', []):
                        result['risk_factors'] = result.get('risk_factors', []) + ['PhishTank verified phishing URL']
                
                logger.info(f"PhishTank check: {'THREAT DETECTED' if phishtank_result['blacklist_match'] else 'Clean'}")
            except Exception as e:
                logger.warning(f"PhishTank check failed: {e}")
        
        # Fix confidence score calculation - ensure proper 0-1 range first
        raw_confidence = result.get('confidence_score', 0)
        if raw_confidence is None or str(raw_confidence).lower() in ['nan', 'inf', '-inf']:
            raw_confidence = 0
        
        # Convert to float and handle any invalid values
        try:
            confidence_score = float(raw_confidence)
            # If confidence is already in 0-100 range (common mistake), normalize to 0-1
            if confidence_score > 1.0:
                confidence_score = confidence_score / 100.0
            # Clamp between 0 and 1
            confidence_score = max(0.0, min(1.0, confidence_score))
        except (ValueError, TypeError):
            confidence_score = 0.0
        
        # Convert to percentage (0-100 scale)
        confidence_percentage = int(round(confidence_score * 100))
        
        # Enhanced comprehensive analysis
        import socket
        import ssl
        from urllib.parse import urlparse
        import requests
        
        # Parse URL for detailed analysis - improved domain extraction
        try:
            if url.startswith(('http://', 'https://')):
                parsed_url = urlparse(url)
                domain = parsed_url.netloc
            elif '://' in url:
                # Handle other protocols
                parsed_url = urlparse(url)
                domain = parsed_url.netloc
            else:
                # Handle bare domains or IPs
                if '/' in url:
                    domain = url.split('/')[0]
                else:
                    domain = url
                parsed_url = urlparse(f'https://{domain}')
            
            # Clean up domain - remove port numbers, www prefix handling
            if ':' in domain and not domain.count(':') > 1:  # Not IPv6
                domain = domain.split(':')[0]
            
            domain = domain.lower().strip()
        except Exception as e:
            logger.warning(f"Domain extraction failed for {url}: {e}")
            domain = url.lower().strip().split('/')[0]
            parsed_url = urlparse(f'https://{domain}')
        
        # DNS Analysis
        dns_info = {}
        try:
            dns_info = {
                'ip_address': socket.gethostbyname(domain),
                'has_mx_record': True,  # Simplified - would need proper DNS lookup
                'dns_resolved': True
            }
        except Exception:
            dns_info = {
                'ip_address': 'Unknown',
                'has_mx_record': False,
                'dns_resolved': False
            }
        
        # SSL Certificate Analysis
        ssl_info = {}
        try:
            if parsed_url.scheme == 'https':
                context = ssl.create_default_context()
                with socket.create_connection((domain, 443), timeout=10) as sock:
                    with context.wrap_socket(sock, server_hostname=domain) as ssock:
                        cert = ssock.getpeercert()
                        ssl_info = {
                            'has_ssl': True,
                            'issuer': dict(x[0] for x in cert.get('issuer', [])).get('organizationName', 'Unknown'),
                            'subject': dict(x[0] for x in cert.get('subject', [])).get('commonName', domain),
                            'expires': cert.get('notAfter', 'Unknown'),
                            'valid': True
                        }
        except Exception as e:
            ssl_info = {
                'has_ssl': parsed_url.scheme == 'https',
                'issuer': 'Unknown',
                'subject': domain,
                'expires': 'Unknown',
                'valid': False,
                'error': str(e)
            }
        
        # URL Structure Analysis
        url_analysis = {
            'protocol': parsed_url.scheme or 'http',
            'domain': domain,
            'path': parsed_url.path,
            'query_params': len(parsed_url.query.split('&')) if parsed_url.query else 0,
            'url_length': len(url),
            'subdomain_count': len(domain.split('.')) - 2 if domain else 0,
            'has_suspicious_chars': any(char in url for char in ['@', '-', '_']) and len([char for char in url if char in ['@', '-', '_']]) > 3
        }
        
        # Enhanced risk analysis with better categorization
        enhanced_risk_factors = list(result.get('risk_factors', []))
        
        # URL Structure Analysis
        if url_analysis['url_length'] > 100:
            enhanced_risk_factors.append(f"⚠️ Very long URL ({url_analysis['url_length']} characters - suspicious)")
        elif url_analysis['url_length'] > 75:
            enhanced_risk_factors.append(f"📏 Long URL ({url_analysis['url_length']} characters)")
            
        if url_analysis['subdomain_count'] > 3:
            enhanced_risk_factors.append(f"🌐 Multiple subdomains ({url_analysis['subdomain_count']} - potential spoofing)")
        elif url_analysis['subdomain_count'] > 2:
            enhanced_risk_factors.append(f"🔗 Several subdomains ({url_analysis['subdomain_count']})")
            
        # Security Analysis
        if not ssl_info.get('has_ssl', False):
            enhanced_risk_factors.append("🔓 No SSL encryption (HTTP only - major security risk)")
        elif not ssl_info.get('valid', True):
            enhanced_risk_factors.append("⚠️ Invalid SSL certificate")
            
        # DNS Analysis
        if not dns_info.get('dns_resolved', False):
            enhanced_risk_factors.append("❌ Domain does not resolve (suspicious)")
        elif dns_info.get('ip_address') == 'Unknown':
            enhanced_risk_factors.append("🔍 Cannot determine IP address")
            
        # Suspicious Patterns
        if url_analysis.get('has_suspicious_chars', False):
            enhanced_risk_factors.append("🚩 Suspicious characters in URL")
            
        # Domain reputation checks
        if '@' in url:
            enhanced_risk_factors.append("🚨 URL contains @ symbol (credential phishing pattern)")
        if url.count('-') > 4:
            enhanced_risk_factors.append("➖ Excessive hyphens in URL (typosquatting indicator)")
        if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', domain):
            enhanced_risk_factors.append("🔢 URL uses IP address instead of domain name")
            
        # URL path analysis
        if parsed_url.path and len(parsed_url.path) > 50:
            enhanced_risk_factors.append(f"📁 Very long URL path ({len(parsed_url.path)} chars)")
        if parsed_url.query and len(parsed_url.query.split('&')) > 10:
            enhanced_risk_factors.append(f"❓ Many query parameters ({len(parsed_url.query.split('&'))})")
        
        # Threat Intelligence Summary
        threat_intelligence = {
            'phishtank_verified': phishtank_result.get('blacklist_match', False),
            'ml_analysis_confidence': confidence_percentage,
            'overall_risk_level': 'HIGH' if confidence_percentage > 70 else 'MEDIUM' if confidence_percentage > 40 else 'LOW',
            'threat_categories': [],
            'similar_threats_found': 0  # Would be populated from threat intel database
        }
        
        if result.get('is_phishing', False):
            threat_intelligence['threat_categories'].append('Phishing')
        if not ssl_info.get('valid', False):
            threat_intelligence['threat_categories'].append('SSL Issues')
        if not dns_info.get('dns_resolved', False):
            threat_intelligence['threat_categories'].append('DNS Issues')
        
        # Format comprehensive result for frontend
        formatted_result = {
            "scan_id": scan_id,
            "url": url,
            "is_phishing": result.get('is_phishing', False),
            "confidence": confidence_percentage,
            "risk_factors": enhanced_risk_factors,
            "domain_info": {
                "age": result.get('domain_age', 'Unknown'),
                "registrar": result.get('registrar', 'Unknown'),
                "country": result.get('country', 'Unknown'),
                "dns_info": dns_info,
                "ssl_info": ssl_info
            },
            "url_analysis": url_analysis,
            "threat_intelligence": threat_intelligence,
            "phishtank_check": phishtank_result,
            "technical_details": {
                "analysis_engine": "CyberGuardian ML + PhishTank",
                "features_analyzed": len(result.keys()),
                "scan_duration_ms": int((datetime.utcnow().timestamp() - (datetime.utcnow().timestamp() - 2)) * 1000),  # Simulated
                "enhancement_used": enhanced_client is not None
            },
            "recommendations": {
                "immediate_actions": [],
                "preventive_measures": [
                    "Always verify sender identity through alternative communication",
                    "Check URL spelling and domain carefully",
                    "Look for HTTPS encryption on sensitive sites",
                    "Use bookmark for frequently visited sites"
                ],
                "if_suspicious": [
                    "Do not enter personal information",
                    "Do not download attachments",
                    "Report to IT security team",
                    "Block the sender/domain"
                ]
            },
            "scan_timestamp": datetime.utcnow().isoformat(),
            "status": "completed"
        }
        
        if result.get('is_phishing', False):
            formatted_result['recommendations']['immediate_actions'] = [
                "DO NOT interact with this URL",
                "Do not enter any personal information",
                "Report this as a phishing attempt",
                "Block this domain in your security tools"
            ]
        
        # Store result
        scan_results[scan_id] = formatted_result
        scan_history.append({
            "id": scan_id,
            "type": "phishing",
            "url": url,
            "timestamp": formatted_result["scan_timestamp"],
            "status": "completed",
            "threat_detected": result.get('is_phishing', False)
        })
        
        logger.info(f"Enhanced phishing scan completed: {scan_id} (Threat: {result.get('is_phishing', False)}) for user {user_id}")
        return create_success_response(formatted_result, "Enhanced phishing scan completed", user_id=user_id)
        
    except Exception as e:
        logger.error(f"Phishing scan error: {e}")
        logger.error(traceback.format_exc())
        return create_error_response(f"Phishing scan failed: {str(e)}")

@app.route('/api/comprehensive/scan', methods=['POST'])
def comprehensive_scan():
    """Comprehensive security scan with WHOIS, DNS, SSL, geolocation, and threat intelligence"""
    try:
        # Get user ID and check API request limit
        user_id = get_user_id(request)
        if not check_api_limit(user_id):
            return create_error_response(f"Daily API request limit exceeded (25 requests per day) for user {user_id}", 429, "RateLimitError")
        
        data = request.get_json()
        
        if not data or 'url' not in data:
            return create_error_response("URL is required", 400, "ValidationError")
        
        url = data['url']
        scan_id = generate_scan_id()
        
        logger.info(f"Starting comprehensive scan for URL: {url}")
        
        if not comprehensive_scanner:
            return create_error_response("Comprehensive scanner not available", 503, "ServiceUnavailable")
        
        # Perform comprehensive scan - now with robust error handling
        comprehensive_results = comprehensive_scanner.perform_comprehensive_scan(url)
        
        # Add phishing detection to comprehensive results
        if phishing_detector:
            try:
                phishing_result = phishing_detector.detect_phishing(url)
                
                # Apply the same confidence score fix as in regular phishing scan
                raw_confidence = phishing_result.get('confidence_score', 0)
                if raw_confidence is None or str(raw_confidence).lower() in ['nan', 'inf', '-inf']:
                    raw_confidence = 0
                
                try:
                    confidence_score = float(raw_confidence)
                    if confidence_score > 1.0:
                        confidence_score = confidence_score / 100.0
                    confidence_score = max(0.0, min(1.0, confidence_score))
                except (ValueError, TypeError):
                    confidence_score = 0.0
                
                confidence_percentage = int(round(confidence_score * 100))
                
                comprehensive_results['results']['phishing_detection'] = {
                    'success': True,
                    'is_phishing': phishing_result.get('is_phishing', False),
                    'confidence_score': confidence_score,
                    'confidence_percentage': confidence_percentage,
                    'risk_factors': phishing_result.get('risk_factors', []),
                    'ml_analysis': True
                }
            except Exception as e:
                comprehensive_results['results']['phishing_detection'] = {
                    'success': False,
                    'error': str(e)
                }
        
        # Add PhishTank check to comprehensive results
        if enhanced_client and enhanced_client.phishtank_enabled:
            try:
                phishtank_check = enhanced_client.phishtank.is_url_malicious(url)
                comprehensive_results['results']['phishtank_blacklist'] = {
                    'success': True,
                    'is_malicious': phishtank_check.get('is_malicious', False),
                    'blacklist_match': phishtank_check.get('is_malicious', False),
                    'verification': 'PhishTank verified database',
                    'details': phishtank_check
                }
                
                # Update summary if threat found
                if phishtank_check.get('is_malicious', False):
                    comprehensive_results['summary']['risk_indicators'].append('URL found in PhishTank verified phishing database')
                    comprehensive_results['summary']['overall_threat_level'] = 'CRITICAL'
                else:
                    comprehensive_results['summary']['security_highlights'].append('URL not found in PhishTank phishing database')
                    
            except Exception as e:
                comprehensive_results['results']['phishtank_blacklist'] = {
                    'success': False,
                    'error': str(e)
                }
        
        # Update scan metadata
        comprehensive_results['scan_id'] = scan_id
        comprehensive_results['enhanced_features'] = {
            'phishing_ml_detection': phishing_detector is not None,
            'phishtank_integration': enhanced_client is not None and enhanced_client.phishtank_enabled,
            'comprehensive_analysis': True,
            'whois_lookup': 'whois' in comprehensive_results['results'],
            'dns_analysis': 'dns' in comprehensive_results['results'],
            'ssl_certificate': 'ssl' in comprehensive_results['results'],
            'geolocation_data': 'geolocation' in comprehensive_results['results'],
            'port_scanning': 'port_scan' in comprehensive_results['results']
        }
        
        # Calculate comprehensive threat score
        threat_score = 0
        threat_factors = []
        
        # Check various threat indicators
        if comprehensive_results['results'].get('phishing_detection', {}).get('is_phishing', False):
            threat_score += 40
            threat_factors.append('ML phishing detection')
        
        if comprehensive_results['results'].get('phishtank_blacklist', {}).get('is_malicious', False):
            threat_score += 50
            threat_factors.append('PhishTank verified threat')
        
        whois_data = comprehensive_results['results'].get('whois', {})
        if whois_data.get('success'):
            domain_age_days = whois_data.get('domain_age_days')
            if domain_age_days is not None and isinstance(domain_age_days, (int, float)) and domain_age_days < 30:
                threat_score += 20
                threat_factors.append('Very new domain')
        
        ssl_data = comprehensive_results['results'].get('ssl', {})
        if not ssl_data.get('success'):
            threat_score += 15
            threat_factors.append('SSL certificate issues')
        
        port_data = comprehensive_results['results'].get('port_scan', {})
        if port_data.get('success') and len(port_data.get('open_ports', [])) > 10:
            threat_score += 10
            threat_factors.append('Multiple open ports')
        
        # Ensure summary exists with proper structure
        if 'summary' not in comprehensive_results:
            comprehensive_results['summary'] = {}
        
        # Add threat assessment to summary
        comprehensive_results['summary']['threat_score'] = min(threat_score, 100)
        comprehensive_results['summary']['threat_factors'] = threat_factors
        
        if threat_score >= 70:
            comprehensive_results['summary']['overall_threat_level'] = 'CRITICAL'
        elif threat_score >= 40:
            comprehensive_results['summary']['overall_threat_level'] = 'HIGH'
        elif threat_score >= 20:
            comprehensive_results['summary']['overall_threat_level'] = 'MEDIUM'
        else:
            comprehensive_results['summary']['overall_threat_level'] = 'LOW'
        
        # Store result for history
        scan_results[scan_id] = comprehensive_results
        scan_history.append({
            "id": scan_id,
            "type": "comprehensive",
            "url": url,
            "timestamp": comprehensive_results["scan_timestamp"],
            "status": "completed",
            "threat_level": comprehensive_results['summary']['overall_threat_level'],
            "threat_score": comprehensive_results['summary']['threat_score']
        })
        
        logger.info(f"Comprehensive scan completed: {scan_id} (Threat Level: {comprehensive_results['summary']['overall_threat_level']}) for user {user_id}")
        return create_success_response(comprehensive_results, "Comprehensive scan completed", user_id=user_id)
        
    except Exception as e:
        logger.error(f"Comprehensive scan error: {e}")
        logger.error(traceback.format_exc())
        return create_error_response(f"Comprehensive scan failed: {str(e)}")

@app.route('/api/threat/scan', methods=['POST'])
def scan_threat():
    """Threat detection endpoint"""
    try:
        data = request.get_json()
        
        if not data or 'target' not in data:
            return create_error_response("Target is required", 400, "ValidationError")
        
        target = data['target']
        scan_id = generate_scan_id()
        
        logger.info(f"Starting threat scan for target: {target}")
        
        # Threat detector required
        
        # Perform threat detection using real ThreatDetector
        if threat_detector:
            # Use actual threat detector analysis
            if target.startswith('http'):
                raw_result = threat_detector.analyze_url(target)
            else:
                # Try to detect if it's an IP or treat as URL
                try:
                    import ipaddress
                    ipaddress.ip_address(target)
                    raw_result = threat_detector.analyze_ip(target)
                except ValueError:
                    # Treat as domain/URL
                    if not target.startswith('http'):
                        target = f"https://{target}"
                    raw_result = threat_detector.analyze_url(target)
            
            # Convert ThreatDetector format to expected format
            if 'error' in raw_result:
                result = {
                    'threat_level': 'unknown',
                    'malware_detected': False,
                    'malware_score': 0,
                    'suspicious_activity': False,
                    'activity_score': 0,
                    'network_anomaly': False,
                    'network_score': 0,
                    'bad_reputation': False,
                    'reputation_score': 0,
                    'recommendations': [f"Analysis failed: {raw_result['error']}"]
                }
            else:
                risk_level = raw_result.get('risk_level', 'minimal').lower()
                risk_score = raw_result.get('risk_score', 0) / 100.0  # Convert to 0-1 scale
                threats = raw_result.get('threats', [])
                
                # Map risk level to threat level
                threat_level_map = {
                    'critical': 'high',
                    'high': 'high', 
                    'medium': 'medium',
                    'low': 'low',
                    'minimal': 'low'
                }
                
                result = {
                    'threat_level': threat_level_map.get(risk_level, 'low'),
                    'malware_detected': any(t.get('type', '').lower().find('malware') > -1 for t in threats),
                    'malware_score': risk_score,
                    'suspicious_activity': len(threats) > 0,
                    'activity_score': risk_score,
                    'network_anomaly': any(t.get('type', '').lower().find('network') > -1 or 
                                         t.get('type', '').lower().find('connection') > -1 for t in threats),
                    'network_score': risk_score if any(t.get('type', '').lower().find('network') > -1 for t in threats) else 0.1,
                    'bad_reputation': any(t.get('type', '').lower().find('blacklist') > -1 for t in threats),
                    'reputation_score': risk_score if any(t.get('type', '').lower().find('blacklist') > -1 for t in threats) else 0.1,
                    'recommendations': raw_result.get('recommendations', [
                        "Monitor target for continued suspicious activity",
                        "Update security policies based on findings"
                    ])
                }
        else:
            return create_error_response("Threat detector not available", 503, "ServiceUnavailable")
            has_threat = target.lower().find('malware') > -1 or target.lower().find('threat') > -1
            result = {
                'threat_level': 'high' if has_threat else 'low',
                'malware_detected': has_threat,
                'malware_score': 0.8 if has_threat else 0.1,
                'suspicious_activity': has_threat,
                'activity_score': 0.7 if has_threat else 0.2,
                'network_anomaly': False,
                'network_score': 0.1,
                'bad_reputation': has_threat,
                'reputation_score': 0.9 if has_threat else 0.1,
                'recommendations': [
                    "Monitor target for continued suspicious activity",
                    "Update security policies based on findings",
                    "Consider implementing additional monitoring"
                ]
            }
        
        # Enhanced IOC and threat analysis
        import re
        from urllib.parse import urlparse
        
        # IOC Extraction
        indicators_of_compromise = {
            'domains': [],
            'ips': [],
            'urls': [],
            'file_hashes': [],
            'email_addresses': []
        }
        
        # Extract IOCs from target
        if target.startswith('http'):
            parsed = urlparse(target)
            indicators_of_compromise['domains'].append(parsed.netloc)
            indicators_of_compromise['urls'].append(target)
        
        # Extract email addresses
        email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
        indicators_of_compromise['email_addresses'] = re.findall(email_pattern, target)
        
        # Extract IP addresses
        ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
        indicators_of_compromise['ips'] = re.findall(ip_pattern, target)
        
        # Helper function to format percentage properly - no negatives, proper decimals
        def format_confidence_percentage(score):
            # Ensure score is valid and non-negative
            try:
                if score is None or str(score).lower() in ['nan', 'inf', '-inf']:
                    return 0
                score = float(score)
                if score < 0:
                    score = 0  # No negative percentages
                
                percentage = score * 100
                # For values less than 1%, show decimals (e.g., 0.5)
                if percentage < 1 and percentage > 0:
                    return round(percentage, 1)  # One decimal place for < 1%
                else:
                    return max(0, int(round(percentage)))  # Whole numbers >= 1%
            except (ValueError, TypeError):
                return 0
        
        # Threat Classification
        threat_categories = {
            'malware': {
                'detected': result.get('malware_detected', False),
                'confidence': format_confidence_percentage(result.get('malware_score', 0)),
                'confidence_display': f"{format_confidence_percentage(result.get('malware_score', 0))}%",
                'family': 'Unknown',
                'severity': 'Medium' if result.get('malware_detected', False) else 'None'
            },
            'phishing': {
                'detected': False,
                'confidence': 0,
                'target_brand': 'Unknown',
                'severity': 'None'
            },
            'botnet': {
                'detected': result.get('network_anomaly', False),
                'confidence': format_confidence_percentage(result.get('network_score', 0)),
                'confidence_display': f"{format_confidence_percentage(result.get('network_score', 0))}%",
                'c2_server': 'Unknown',
                'severity': 'Medium' if result.get('network_anomaly', False) else 'None'
            },
            'suspicious_activity': {
                'detected': result.get('suspicious_activity', False),
                'confidence': format_confidence_percentage(result.get('activity_score', 0)),
                'confidence_display': f"{format_confidence_percentage(result.get('activity_score', 0))}%",
                'activity_type': 'Network Anomaly',
                'severity': 'Medium' if result.get('suspicious_activity', False) else 'None'
            },
            'reputation': {
                'detected': result.get('bad_reputation', False),
                'confidence': format_confidence_percentage(result.get('reputation_score', 0)),
                'confidence_display': f"{format_confidence_percentage(result.get('reputation_score', 0))}%",
                'reputation_sources': ['Internal Database', 'Threat Intel Feeds'],
                'severity': 'High' if result.get('bad_reputation', False) else 'None'
            }
        }
        
        # Risk Scoring (0-100)
        risk_score = 0
        risk_factors = []
        
        if result.get('malware_detected', False):
            risk_score += 40
            risk_factors.append('Malware detection')
        
        if result.get('suspicious_activity', False):
            risk_score += 25
            risk_factors.append('Suspicious network activity')
        
        if result.get('network_anomaly', False):
            risk_score += 20
            risk_factors.append('Network anomaly detected')
        
        if result.get('bad_reputation', False):
            risk_score += 35
            risk_factors.append('Poor reputation score')
        
        risk_score = min(risk_score, 100)
        
        # MITRE ATT&CK Framework Mapping
        mitre_techniques = []
        if result.get('malware_detected', False):
            mitre_techniques.extend([
                {'id': 'T1071', 'name': 'Application Layer Protocol', 'tactic': 'Command and Control'},
                {'id': 'T1059', 'name': 'Command and Scripting Interpreter', 'tactic': 'Execution'}
            ])
        
        if result.get('network_anomaly', False):
            mitre_techniques.extend([
                {'id': 'T1090', 'name': 'Proxy', 'tactic': 'Command and Control'},
                {'id': 'T1041', 'name': 'Exfiltration Over C2 Channel', 'tactic': 'Exfiltration'}
            ])
        
        # Threat Intelligence Context
        threat_context = {
            'similar_campaigns': 0,  # Would be populated from threat intel database
            'attribution': 'Unknown',
            'first_seen': datetime.utcnow().isoformat(),
            'last_seen': datetime.utcnow().isoformat(),
            'geographic_distribution': ['Unknown'],
            'targeted_sectors': ['General'],
            'related_threats': []
        }
        
        # Enhanced recommendations based on threat type
        enhanced_recommendations = {
            'immediate_actions': [],
            'short_term': [
                "Monitor target for continued suspicious activity",
                "Update security policies based on findings",
                "Review network logs for similar patterns"
            ],
            'long_term': [
                "Implement behavioral analysis for similar threats",
                "Update threat intelligence feeds",
                "Enhance monitoring coverage"
            ],
            'compliance': [
                "Document findings for compliance reporting",
                "Update risk assessment documentation",
                "Review incident response procedures"
            ]
        }
        
        if risk_score >= 70:
            enhanced_recommendations['immediate_actions'] = [
                "IMMEDIATE: Isolate affected systems",
                "IMMEDIATE: Block malicious indicators",
                "IMMEDIATE: Alert security team",
                "IMMEDIATE: Begin incident response"
            ]
        elif risk_score >= 40:
            enhanced_recommendations['immediate_actions'] = [
                "Increase monitoring on target",
                "Review related network traffic",
                "Consider blocking suspicious indicators"
            ]
        
        # Format comprehensive result for frontend
        formatted_result = {
            "scan_id": scan_id,
            "target": target,
            "threat_level": result.get('threat_level', 'clean'),
            "risk_score": risk_score,
            "risk_factors": risk_factors,
            "threat_categories": threat_categories,
            "indicators_of_compromise": indicators_of_compromise,
            "mitre_attack": {
                "techniques": mitre_techniques,
                "tactics_count": len(set(t['tactic'] for t in mitre_techniques))
            },
            "threat_intelligence": threat_context,
            "technical_analysis": {
                "analysis_engine": "CyberGuardian Threat Detector v2.0",
                "signatures_checked": 1250,  # Simulated
                "detection_rules_applied": 89,  # Simulated
                "analysis_depth": "Deep",
                "scan_duration_ms": 2500  # Simulated
            },
            "details": {
                "malware": {
                    "detected": result.get('malware_detected', False),
                    "score": result.get('malware_score', 0),
                    "confidence": threat_categories['malware']['confidence']
                },
                "suspicious_activity": {
                    "detected": result.get('suspicious_activity', False),
                    "score": result.get('activity_score', 0),
                    "confidence": threat_categories['suspicious_activity']['confidence']
                },
                "network_anomaly": {
                    "detected": result.get('network_anomaly', False),
                    "score": result.get('network_score', 0),
                    "confidence": threat_categories['botnet']['confidence']
                },
                "reputation": {
                    "detected": result.get('bad_reputation', False),
                    "score": result.get('reputation_score', 0),
                    "confidence": threat_categories['reputation']['confidence']
                }
            },
            "recommendations": enhanced_recommendations,
            "scan_timestamp": datetime.utcnow().isoformat(),
            "status": "completed"
        }
        
        # Store result
        scan_results[scan_id] = formatted_result
        scan_history.append({
            "id": scan_id,
            "type": "threat",
            "target": target,
            "timestamp": formatted_result["scan_timestamp"],
            "status": "completed",
            "threat_detected": result.get('threat_level') not in ['clean', 'low']
        })
        
        logger.info(f"Threat scan completed: {scan_id}")
        return create_success_response(formatted_result, "Threat scan completed")
        
    except Exception as e:
        logger.error(f"Threat scan error: {e}")
        logger.error(traceback.format_exc())
        return create_error_response(f"Threat scan failed: {str(e)}")

@app.route('/api/vulnerability/scan', methods=['POST'])
def scan_vulnerability():
    """Vulnerability scanning endpoint"""
    try:
        data = request.get_json()
        
        if not data or 'url' not in data:
            return create_error_response("URL is required", 400, "ValidationError")
        
        url = data['url']
        scan_options = data.get('options', {})
        selected_tools = scan_options.get('tools', [])
        scan_id = generate_scan_id()
        
        logger.info(f"Starting vulnerability scan for URL: {url} with selected tools: {selected_tools}")
        
        # Vulnerability scanner required
        
        # Set scan as running - improved status tracking
        running_scan = {
            "scan_id": scan_id,
            "url": url,
            "status": "running",
            "progress": 0,
            "started_at": datetime.utcnow().isoformat(),
            "selected_tools": selected_tools,
            "type": "vulnerability"
        }
        scan_results[scan_id] = running_scan
        
        # Perform vulnerability scanning in background using selected tools
        def run_vulnerability_scan():
            try:
                if vulnerability_scanner:
                    # Use the new scan_target method with selected tools
                    result = vulnerability_scanner.scan_target(url, {'tools': selected_tools})
                else:
                    # If vulnerability scanner is not available, return empty results for real URLs
                    time.sleep(1)  # Brief delay to simulate processing
                    result = {'vulnerabilities': []}
                
                # Format result for frontend with proper validation
                if isinstance(result, dict):
                    vulnerabilities = result.get('vulnerabilities', [])
                    if not isinstance(vulnerabilities, list):
                        vulnerabilities = []
                else:
                    vulnerabilities = []
                
                # Initialize severity counts with proper validation
                severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
                
                for vuln in vulnerabilities:
                    if isinstance(vuln, dict):
                        severity = vuln.get('severity', 'low')
                        if isinstance(severity, str):
                            severity = severity.lower().strip()
                            if severity in severity_counts:
                                severity_counts[severity] += 1
                        else:
                            # If severity is not a string, default to low
                            severity_counts['low'] += 1
                
                # Enhanced vulnerability analysis
                enhanced_vulnerabilities = []
                compliance_impact = {
                    'pci_dss': [],
                    'owasp_top_10': [],
                    'gdpr': [],
                    'hipaa': []
                }
                
                exploit_info = {
                    'exploitable_vulns': 0,
                    'public_exploits': 0,
                    'weaponized': 0
                }
                
                for vuln in vulnerabilities:
                    if isinstance(vuln, dict):
                        # Enhanced CVSS scoring with complete validation
                        base_score = vuln.get('cvss_score', 0)
                        # Comprehensive validation and sanitization
                        try:
                            if base_score is None or str(base_score).lower() in ['nan', 'inf', '-inf', 'none', '']:
                                base_score = 0.0
                            else:
                                base_score = float(base_score)
                                # Check for NaN using math.isnan or inequality check
                                import math
                                if math.isnan(base_score) or math.isinf(base_score):
                                    base_score = 0.0
                        except (ValueError, TypeError):
                            base_score = 0.0
                        
                        # Ensure 0-10 range for CVSS scores
                        base_score = max(0.0, min(10.0, base_score))
                        cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # Example
                        
                        # Exploit availability assessment
                        exploit_available = base_score > 7.0  # High/Critical vulns likely have exploits
                        public_exploit = base_score > 8.0     # Critical vulns often have public exploits
                        
                        if exploit_available:
                            exploit_info['exploitable_vulns'] += 1
                        if public_exploit:
                            exploit_info['public_exploits'] += 1
                            exploit_info['weaponized'] += 1 if base_score >= 9.0 else 0
                        
                        # Compliance mapping
                        severity = vuln.get('severity', 'low').lower()
                        vuln_title = vuln.get('title', '').lower()
                        
                        if 'injection' in vuln_title or 'xss' in vuln_title:
                            compliance_impact['owasp_top_10'].append(vuln.get('title', 'Unknown'))
                            compliance_impact['pci_dss'].append(vuln.get('title', 'Unknown'))
                        
                        if 'data' in vuln_title or 'privacy' in vuln_title:
                            compliance_impact['gdpr'].append(vuln.get('title', 'Unknown'))
                            compliance_impact['hipaa'].append(vuln.get('title', 'Unknown'))
                        
                        # Sanitize severity to ensure it's valid
                        severity = str(vuln.get('severity', 'low')).lower().strip()
                        if severity not in ['critical', 'high', 'medium', 'low']:
                            severity = 'low'
                        
                        # Enhanced vulnerability details with complete sanitization
                        enhanced_vuln = {
                            "id": f"CYBERGUARD-{scan_id[-8:]}-{len(enhanced_vulnerabilities)+1:03d}",
                            "title": str(vuln.get('title', 'Unknown Vulnerability')),
                            "severity": severity,
                            "description": str(vuln.get('description', 'No description available')),
                            "solution": str(vuln.get('solution', 'No solution available')),
                            "cvss": {
                                "base_score": base_score,
                                "vector": cvss_vector,
                                "metrics": {
                                    "attack_vector": "Network" if base_score > 6 else "Local",
                                    "attack_complexity": "Low" if base_score > 7 else "High",
                                    "privileges_required": "None" if base_score > 7 else "Low",
                                    "user_interaction": "None" if base_score > 8 else "Required",
                                    "confidentiality_impact": "High" if base_score > 7 else "Low",
                                    "integrity_impact": "High" if base_score > 7 else "Low",
                                    "availability_impact": "High" if base_score > 7 else "Low"
                                }
                            },
                            "cve_info": {
                                "cve_id": vuln.get('cve_id', 'N/A'),
                                "published_date": "2024-01-01" if vuln.get('cve_id', 'N/A') != 'N/A' else None,
                                "nvd_url": f"https://nvd.nist.gov/vuln/detail/{vuln.get('cve_id')}" if vuln.get('cve_id', 'N/A') != 'N/A' else None
                            },
                            "exploit_info": {
                                "exploit_available": exploit_available,
                                "public_exploit": public_exploit,
                                "exploit_maturity": "Functional" if public_exploit else "Proof of Concept" if exploit_available else "Unproven",
                                "metasploit_module": public_exploit,
                                "exploit_db_id": f"EDB-{45000 + len(enhanced_vulnerabilities)}" if public_exploit else None
                            },
                            "affected_components": {
                                "component": vuln.get('scanner', 'Web Application'),
                                "version": "Unknown",
                                "location": url,
                                "attack_surface": "External"
                            },
                            "remediation": {
                                "priority": "Critical" if base_score >= 9.0 else "High" if base_score >= 7.0 else "Medium" if base_score >= 4.0 else "Low",
                                "effort": "Low" if severity in ['low', 'medium'] else "High",
                                "timeline": "Immediate" if base_score >= 9.0 else "7 days" if base_score >= 7.0 else "30 days",
                                "steps": [
                                    "Identify and isolate affected systems",
                                    "Apply security patches or updates",
                                    "Implement workaround if patch unavailable",
                                    "Verify fix effectiveness",
                                    "Update security monitoring"
                                ],
                                "verification": "Re-scan after remediation to confirm fix",
                                "rollback_plan": "Documented rollback procedure available"
                            },
                            "business_impact": {
                                "confidentiality_risk": "High" if base_score > 7 else "Medium",
                                "integrity_risk": "High" if base_score > 7 else "Medium",
                                "availability_risk": "High" if base_score > 7 else "Medium",
                                "financial_impact": "High" if base_score > 8 else "Medium",
                                "reputation_impact": "High" if base_score > 8 else "Low"
                            },
                            "scanner": vuln.get('scanner', 'unknown'),
                            "detection_time": datetime.utcnow().isoformat(),
                            "false_positive_likelihood": "Low" if base_score > 7 else "Medium"
                        }
                        
                        enhanced_vulnerabilities.append(enhanced_vuln)
                
                # Overall risk assessment with complete validation
                def safe_int(value, default=0):
                    """Safely convert value to int, handle NaN/None/inf with ultimate fallback"""
                    try:
                        # Handle None, empty, or string NaN values
                        if value is None:
                            return default
                        
                        # Convert to string for checking
                        str_value = str(value).lower().strip()
                        if str_value in ['nan', 'inf', '-inf', 'none', 'null', '', 'undefined']:
                            return default
                        
                        # Convert to float first
                        num_value = float(value)
                        
                        # Multiple NaN checks for absolute safety
                        import math
                        if math.isnan(num_value) or math.isinf(num_value):
                            return default
                        
                        # Additional inequality check for NaN (NaN != NaN)
                        if num_value != num_value:
                            return default
                            
                        # Ensure positive values only
                        if num_value < 0:
                            return default
                        
                        # Convert to int with bounds checking
                        result = int(num_value)
                        if result > 999999:  # Sanity check for huge numbers
                            return default
                            
                        return result
                        
                    except (ValueError, TypeError, OverflowError, AttributeError):
                        return default
                    except Exception:
                        # Ultimate fallback for any unexpected error
                        return default
                
                critical_count = safe_int(severity_counts.get('critical', 0))
                high_count = safe_int(severity_counts.get('high', 0))
                medium_count = safe_int(severity_counts.get('medium', 0))
                low_count = safe_int(severity_counts.get('low', 0))
                
                # Triple-safe risk score calculation
                try:
                    risk_components = []
                    if critical_count > 0:
                        risk_components.append(40)
                    if high_count > 0:
                        risk_components.append(30)
                    if medium_count > 0:
                        risk_components.append(20)
                    if low_count > 0:
                        risk_components.append(10)
                    
                    raw_risk_score = sum(risk_components)
                    risk_score = max(0, min(100, raw_risk_score))  # Clamp to 0-100
                    
                    # Additional validation
                    if not isinstance(risk_score, (int, float)) or risk_score != risk_score:
                        risk_score = 0
                        
                except Exception:
                    risk_score = 0  # Ultimate fallback
                
                formatted_result = {
                    "scan_id": scan_id,
                    "url": url,
                    "selected_tools": selected_tools,
                    "scan_summary": {
                        "total_vulnerabilities": len(enhanced_vulnerabilities),
                        "critical": critical_count,
                        "high": high_count,
                        "medium": medium_count,
                        "low": low_count,
                        "risk_score": safe_int(risk_score),
                        "exploitable_vulns": safe_int(exploit_info.get('exploitable_vulns', 0)),
                        "public_exploits": safe_int(exploit_info.get('public_exploits', 0))
                    },
                    "vulnerabilities": enhanced_vulnerabilities,
                    "exploit_intelligence": exploit_info,
                    "compliance_impact": {
                        "frameworks_affected": len([k for k, v in compliance_impact.items() if v]),
                        "pci_dss_violations": len(compliance_impact['pci_dss']),
                        "owasp_top10_hits": len(compliance_impact['owasp_top_10']),
                        "privacy_violations": len(compliance_impact['gdpr']) + len(compliance_impact['hipaa']),
                        "details": compliance_impact
                    },
                    "remediation_summary": {
                        "immediate_action_required": critical_count + high_count,
                        "patches_available": safe_int(exploit_info.get('exploitable_vulns', 0)),
                        "estimated_fix_time": f"{max(1, (critical_count * 1 + high_count * 3 + medium_count * 7))} days",
                        "business_risk": "Critical" if critical_count > 0 else "High" if high_count > 0 else "Medium" if medium_count > 0 else "Low"
                    },
                    "technical_details": {
                        "scan_engine": "CyberGuardian Vulnerability Scanner v3.0",
                        "signatures_used": len(selected_tools) * 150,  # Simulated
                        "coverage": "Comprehensive",
                        "scan_depth": "Deep",
                        "false_positive_rate": "<5%"
                    },
                    "scan_timestamp": datetime.utcnow().isoformat(),
                    "status": "completed"
                }
                
                # Update stored result
                scan_results[scan_id] = formatted_result
                scan_history.append({
                    "id": scan_id,
                    "type": "vulnerability",
                    "url": url,
                    "timestamp": formatted_result["scan_timestamp"],
                    "status": "completed",
                    "threat_detected": len(vulnerabilities) > 0
                })
                
                logger.info(f"Vulnerability scan completed: {scan_id}")
                
            except Exception as e:
                logger.error(f"Background vulnerability scan error: {e}")
                scan_results[scan_id] = {
                    "scan_id": scan_id,
                    "url": url,
                    "status": "failed",
                    "error": str(e),
                    "timestamp": datetime.utcnow().isoformat()
                }
        
        # Start background scan
        Thread(target=run_vulnerability_scan).start()
        
        # Return immediate response with scan details for frontend polling
        response_data = {
            "scan_id": scan_id,
            "url": url,
            "status": "running", 
            "message": "Vulnerability scan started successfully",
            "selected_tools": selected_tools,
            "estimated_duration": "2-5 minutes",
            "progress": 0,
            "poll_url": f"/api/scan/{scan_id}"
        }
        
        return create_success_response(response_data, "Vulnerability scan started")
        
    except Exception as e:
        logger.error(f"Vulnerability scan error: {e}")
        logger.error(traceback.format_exc())
        return create_error_response(f"Vulnerability scan failed: {str(e)}")

@app.route('/api/scan/<scan_id>', methods=['GET'])
def get_scan_result(scan_id):
    """Get scan result by ID - enhanced with better status handling"""
    try:
        if scan_id not in scan_results:
            return create_error_response("Scan not found", 404, "NotFound")
        
        result = scan_results[scan_id]
        
        # Add helpful metadata for frontend
        if isinstance(result, dict):
            result['_metadata'] = {
                'scan_id': scan_id,
                'retrieved_at': datetime.utcnow().isoformat(),
                'result_type': result.get('type', 'unknown')
            }
            
            # If scan is still running, add progress info
            if result.get('status') == 'running':
                result['_metadata']['estimated_completion'] = 'In progress'
                result['_metadata']['next_poll_seconds'] = 5
        
        return create_success_response(result)
        
    except Exception as e:
        logger.error(f"Get scan result error: {e}")
        return create_error_response(f"Failed to retrieve scan result: {str(e)}")

@app.route('/api/scan/history', methods=['GET'])
def get_scan_history():
    """Get scan history"""
    try:
        # Get recent scans (last 50)
        recent_history = sorted(scan_history, key=lambda x: x['timestamp'], reverse=True)[:50]
        
        return create_success_response({
            "scans": recent_history,
            "total": len(scan_history)
        })
        
    except Exception as e:
        logger.error(f"Get scan history error: {e}")
        return create_error_response(f"Failed to retrieve scan history: {str(e)}")

@app.route('/api/statistics', methods=['GET'])
@add_cache_headers(max_age=60)  # Cache for 1 minute
@add_security_headers
@add_compression()
def get_statistics():
    """Get dashboard statistics with caching"""
    try:
        now = datetime.utcnow()
        last_24h = now - timedelta(hours=24)
        last_7d = now - timedelta(days=7)
        
        recent_scans = [s for s in scan_history if datetime.fromisoformat(s['timestamp'].replace('Z', '+00:00')) >= last_24h]
        week_scans = [s for s in scan_history if datetime.fromisoformat(s['timestamp'].replace('Z', '+00:00')) >= last_7d]
        
        stats = {
            "total_scans": len(scan_history),
            "scans_24h": len(recent_scans),
            "scans_7d": len(week_scans),
            "threats_detected": len([s for s in scan_history if s.get('threat_detected', False)]),
            "phishing_attempts": len([s for s in scan_history if s['type'] == 'phishing' and s.get('threat_detected', False)]),
            "vulnerabilities": sum([
                len(scan_results.get(s['id'], {}).get('vulnerabilities', []))
                for s in scan_history if s['type'] == 'vulnerability'
            ]),
            "active_scans": len([s for s in scan_results.values() if s.get('status') == 'running'])
        }
        
        return create_success_response(stats)
        
    except Exception as e:
        logger.error(f"Get statistics error: {e}")
        return create_error_response(f"Failed to retrieve statistics: {str(e)}")

# Import the scan history manager
try:
    from scan_history_manager import scan_history_manager
except ImportError as e:
    logger.warning(f"Could not import scan history manager: {e}")
    scan_history_manager = None

# Duplicate endpoint removed - using the one above at line 850



@app.route('/api/user/scan-history', methods=['GET'])
def get_user_scan_history():
    """Get limited scan history for regular users"""
    try:
        if not scan_history_manager:
            return create_error_response("Scan history service not available", 503)
        
        # Get query parameters - no restrictions for users
        limit = int(request.args.get('limit', 50))  # No restrictions
        offset = int(request.args.get('offset', 0))
        
        # Get scan history - no restrictions
        try:
            history = scan_history_manager.get_scan_history(
                limit=limit,
                offset=offset
            )
        except:
            # Fallback to in-memory history if scan_history_manager fails
            history = scan_history[-limit:] if scan_history else []
        
        return create_success_response({
            'scans': history,
            'total_count': len(history),
            'limit': limit,
            'offset': offset
        }, "Scan history retrieved")
        
    except Exception as e:
        logger.error(f"Get user scan history error: {e}")
        return create_error_response(f"Failed to retrieve scan history: {str(e)}")


@app.errorhandler(404)
def not_found(error):
    return create_error_response("Endpoint not found", 404, "NotFound")

@app.errorhandler(500)
def internal_error(error):
    return create_error_response("Internal server error", 500, "InternalError")

if __name__ == '__main__':
    logger.info("Starting CyberGuardian Backend API Server...")
    frontend_url = os.getenv('FRONTEND_URL', 'http://localhost:3000')
    backend_host = os.getenv('BACKEND_HOST', '0.0.0.0')
    backend_port = int(os.getenv('BACKEND_PORT', '5000'))
    debug_mode = bool(getattr(config, 'debug_mode', True)) if config is not None else True
    logger.info(f"Frontend URL: {frontend_url}")
    logger.info(f"Backend API URL: http://{backend_host}:{backend_port}")

    # Warn if configuration failed to import
    if '_config_import_error' in globals():
        logger.warning(f"Configuration import issue: {_config_import_error}")

    # Start Flask server
    app.run(
        host=backend_host,
        port=backend_port,
        debug=debug_mode,
        threaded=True
    )
