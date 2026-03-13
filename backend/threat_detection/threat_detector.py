#!/usr/bin/env python3
"""
My Threat Detection System - Independent Version
Analyzes URLs and IPs to find threats.
"""

import re
import ssl
import json
import time
import socket
import ipaddress
import requests
import validators
import os
from datetime import datetime
from urllib.parse import urlparse
from flask import Flask, request, jsonify
from dotenv import load_dotenv

# Loading my environment variables
load_dotenv()

app = Flask(__name__)

class ThreatDetector:
    
    def __init__(self):
        self.version = "2.1.0"
        self.request_timeout = 10
        
        # Loading local threat intelligence
        self.blacklisted_domains = {
            'malware.test.com', 'phishing-site.net', 'badactor.org',
            'suspicious-deal.xyz', 'fake-login-bank.com'
        }
        self.blacklisted_ips = {
            '103.27.14.89', '192.168.100.50', '45.129.56.200',
            '185.220.101.102', '109.236.81.131'
        }
        
        self.suspicious_tlds = {'.tk', '.ml', '.ga', '.cf', '.cc', '.xyz', '.top'}
        
        self.suspicious_keywords = [
            'phishing', 'malware', 'virus', 'scam', 'hack', 
            'secure-login', 'verify-account', 'update-payment',
            'signin', 'login-account', 'bank-security'
        ]
        
        print(f"🛡️ Threat Detector v{self.version} initialized in Local Mode")
    
    def analyze_url(self, url):
        """Analyze URL for threats"""
        start_time = time.time()
        
        try:
            # First, let me make sure this URL is actually valid
            if not url.startswith(('http://', 'https://')):
                url = f"https://{url}"
            
            if not validators.url(url):
                return self._create_error("Invalid URL format")
            
            parsed_url = urlparse(url)
            domain = parsed_url.netloc.lower()
            
            # Starting my threat analysis - let's see what we find
            threats = []
            risk_score = 0
            
            # Checking if this domain is on my naughty list
            if domain in self.blacklisted_domains:
                threats.append({
                    'type': 'Blacklisted Domain',
                    'severity': 'Critical',
                    'description': f'Domain {domain} is known malicious'
                })
                risk_score += 50
            
            # Some domain extensions are just sketchy - checking those
            for tld in self.suspicious_tlds:
                if domain.endswith(tld):
                    threats.append({
                        'type': 'Suspicious TLD',
                        'severity': 'Medium',
                        'description': f'Domain uses suspicious TLD: {tld}'
                    })
                    risk_score += 20
                    break
            
            # Really long URLs are often trying to hide something
            if len(url) > 75:
                threats.append({
                    'type': 'Long URL',
                    'severity': 'Low',
                    'description': f'URL is unusually long ({len(url)} chars)'
                })
                risk_score += 10
            
            # Legit sites don't usually use IP addresses in URLs
            ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
            if re.search(ip_pattern, domain):
                threats.append({
                    'type': 'IP Address in URL',
                    'severity': 'High',
                    'description': 'URL uses IP address instead of domain'
                })
                risk_score += 25
            
            # Looking for sketchy words that scammers love to use
            suspicious_found = [kw for kw in self.suspicious_keywords if kw in url.lower()]
            if suspicious_found:
                threats.append({
                    'type': 'Suspicious Keywords',
                    'severity': 'High',
                    'description': f'Contains: {", ".join(suspicious_found)}'
                })
                risk_score += len(suspicious_found) * 8
            
            # Let me check if their SSL certificate is legit
            ssl_result = self._check_ssl(domain)
            threats.extend(ssl_result['threats'])
            risk_score += ssl_result['risk_score']
            
            # Testing if I can actually connect to this site
            conn_result = self._check_connectivity(url)
            threats.extend(conn_result['threats'])
            risk_score += conn_result['risk_score']
            
            # Create standardized response
            return self._create_response(url, 'URL', threats, risk_score, start_time)
            
        except Exception as e:
            return self._create_error(f"Analysis failed: {str(e)}")

    def analyze_ip(self, ip_address):
        """Analyze IP address for threats"""
        start_time = time.time()
        
        try:
            # Making sure this is actually a valid IP address
            try:
                ip_obj = ipaddress.ip_address(ip_address)
            except ValueError:
                return self._create_error("Invalid IP address")
            
            threats = []
            risk_score = 0
            
            # Checking if this IP is on my blacklist of bad actors
            if ip_address in self.blacklisted_ips:
                threats.append({
                    'type': 'Blacklisted IP',
                    'severity': 'Critical',
                    'description': f'IP {ip_address} is known malicious'
                })
                risk_score += 50
            
            # Private IPs might be suspicious depending on context
            if ip_obj.is_private:
                threats.append({
                    'type': 'Private IP',
                    'severity': 'Low',
                    'description': 'IP is in private address space'
                })
                risk_score += 5
            
            # Basic port scan
            port_result = self._check_common_ports(ip_address)
            threats.extend(port_result['threats'])
            risk_score += port_result['risk_score']
            
            return self._create_response(ip_address, 'IP', threats, risk_score, start_time)
            
        except Exception as e:
            return self._create_error(f"IP analysis failed: {str(e)}")

    def _check_ssl(self, domain):
        """Basic SSL certificate check"""
        threats = []
        risk_score = 0
        
        try:
            context = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    
                    # Check expiry
                    not_after = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                    days_to_expire = (not_after - datetime.now()).days
                    
                    if days_to_expire < 0:
                        threats.append({
                            'type': 'Expired SSL Certificate',
                            'severity': 'High',
                            'description': 'SSL certificate has expired'
                        })
                        risk_score += 25
                    elif days_to_expire < 30:
                        threats.append({
                            'type': 'SSL Certificate Expiring Soon',
                            'severity': 'Medium',
                            'description': f'Certificate expires in {days_to_expire} days'
                        })
                        risk_score += 10
                        
        except ssl.SSLError:
            threats.append({
                'type': 'SSL Error',
                'severity': 'Medium',
                'description': 'SSL certificate error or no HTTPS'
            })
            risk_score += 15
        except (socket.timeout, socket.gaierror, ConnectionRefusedError):
            threats.append({
                'type': 'Connection Error',
                'severity': 'Low',
                'description': 'Cannot establish connection'
            })
            risk_score += 5
        
        return {'threats': threats, 'risk_score': risk_score}

    def _check_connectivity(self, url):
        """Basic connectivity and response check"""
        threats = []
        risk_score = 0
        
        try:
            response = requests.get(url, timeout=self.request_timeout, allow_redirects=True)
            
            if response.status_code >= 400:
                threats.append({
                    'type': 'HTTP Error',
                    'severity': 'Medium',
                    'description': f'HTTP {response.status_code} error'
                })
                risk_score += 10
            
            # Check redirects
            if len(response.history) > 3:
                threats.append({
                    'type': 'Multiple Redirects',
                    'severity': 'Low',
                    'description': f'{len(response.history)} redirects detected'
                })
                risk_score += 5
                
        except requests.exceptions.RequestException:
            threats.append({
                'type': 'Request Failed',
                'severity': 'Medium',
                'description': 'Failed to fetch webpage'
            })
            risk_score += 10
        
        return {'threats': threats, 'risk_score': risk_score}

    def _check_common_ports(self, ip_address):
        """Check common ports (limited scan)"""
        threats = []
        risk_score = 0
        
        common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995]
        open_ports = []
        
        for port in common_ports:
            try:
                with socket.create_connection((ip_address, port), timeout=1):
                    open_ports.append(port)
            except (socket.timeout, socket.error, ConnectionRefusedError):
                pass
        
        if len(open_ports) > 8:
            threats.append({
                'type': 'Many Open Ports',
                'severity': 'Medium',
                'description': f'{len(open_ports)} ports open: {open_ports[:5]}...'
            })
            risk_score += 15
        
        return {'threats': threats, 'risk_score': risk_score}

    def _calculate_risk_level(self, score):
        """Calculate risk level from score"""
        if score >= 80: return 'Critical'
        elif score >= 60: return 'High'
        elif score >= 30: return 'Medium'
        elif score >= 10: return 'Low'
        else: return 'Minimal'

    def _generate_recommendations(self, threats, risk_level):
        """Generate security recommendations"""
        recommendations = {
            'immediate_actions': [],
            'short_term': [],
            'long_term': [],
            'compliance': []
        }
        
        if risk_level == 'Critical':
            recommendations['immediate_actions'].append("🚫 BLOCK: Immediate action required")
            recommendations['short_term'].append("🔍 INVESTIGATE: Review all threat indicators")
        elif risk_level == 'High':
            recommendations['immediate_actions'].append("⚠️ CAUTION: Avoid or investigate further")
            recommendations['short_term'].append("🛡️ USE PROTECTION: Enable security measures")
        elif risk_level == 'Medium':
            recommendations['short_term'].append("📋 MONITOR: Keep under observation")
            recommendations['long_term'].append("🔍 VERIFY: Check legitimacy before use")
        else:
            recommendations['long_term'].append("✅ PROCEED: Low risk detected")
            recommendations['compliance'].append("📊 CONTINUE: Regular monitoring")
        
        return recommendations

    def _create_response(self, target, target_type, threats, risk_score, start_time):
        """Create standardized response"""
        risk_score = min(risk_score, 100)
        risk_level = self._calculate_risk_level(risk_score)
        
        # Format threat categories for backend expectation
        threat_categories = {
            'malware': {'detected': False, 'confidence': 0, 'severity': 'None'},
            'suspicious_activity': {'detected': False, 'confidence': 0, 'severity': 'None'},
            'botnet': {'detected': False, 'confidence': 0, 'severity': 'None'},
            'reputation': {'detected': False, 'confidence': 0, 'severity': 'None'}
        }
        
        for t in threats:
            if 'Blacklisted' in t['type']:
                threat_categories['reputation'] = {'detected': True, 'confidence': 90, 'severity': 'Critical'}
            elif 'SSL' in t['type'] or 'Redirects' in t['type']:
                threat_categories['suspicious_activity'] = {'detected': True, 'confidence': 60, 'severity': 'Medium'}
        
        return {
            'data': {
                'threat_level': risk_level,
                'risk_score': risk_score,
                'threat_categories': threat_categories,
                'mitre_attack': {'techniques': [], 'tactics_count': 0},
                'indicators_of_compromise': {
                    'domains': [target] if target_type == 'URL' else [],
                    'ips': [target] if target_type == 'IP' else [],
                    'urls': [], 'file_hashes': [], 'email_addresses': []
                },
                'recommendations': self._generate_recommendations(threats, risk_level)
            },
            'success': True,
            'message': f"Analysis completed for {target}"
        }

    def _create_error(self, message):
        """Create error response"""
        return {
            'success': False,
            'message': message,
            'timestamp': datetime.now().isoformat()
        }

# Initialize detector
detector = ThreatDetector()

# API Routes
@app.route('/health', methods=['GET'])
def health_check():
    return jsonify({
        'status': 'healthy',
        'version': detector.version,
        'timestamp': datetime.now().isoformat()
    })

@app.route('/analyze', methods=['POST'])
def analyze_target():
    data = request.get_json()
    if not data or 'target' not in data:
        return jsonify({'success': False, 'message': 'Target required'}), 400
    
    target = data['target'].strip()
    try:
        ipaddress.ip_address(target)
        result = detector.analyze_ip(target)
    except ValueError:
        result = detector.analyze_url(target)
    
    return jsonify(result)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5001, debug=False)
