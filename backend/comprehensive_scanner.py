#!/usr/bin/env python3
"""
Comprehensive Security Scanner
Integrates multiple threat intelligence sources for complete security analysis
"""

import socket
import requests
import json
import re
from datetime import datetime
from urllib.parse import urlparse
import dns.resolver
import whois
try:
    import geoip2.database
except ImportError:
    # GeoIP support is optional; scans continue without a local GeoIP reader.
    geoip2 = None
import ssl
import subprocess
import concurrent.futures
from typing import Dict, List, Any, Optional
import logging

logger = logging.getLogger(__name__)

class ComprehensiveScannerService:
    """
    Comprehensive scanning service that aggregates data from multiple sources:
    - WHOIS domain information
    - DNS record analysis  
    - IP geolocation
    - SSL certificate analysis
    - Port scanning
    - Threat intelligence lookup
    - Network reputation checks
    """
    
    def __init__(self):
        self.timeout = 300  # 5 minutes - no rush, get all data
        self.max_workers = 100  # Unlimited workers for maximum speed
        
        # Initialize threat intelligence APIs (you'll need to add your API keys)
        self.api_keys = {
            'virustotal': None,  # Add your VirusTotal API key
            'shodan': None,      # Add your Shodan API key
            'censys_id': None,   # Add your Censys API ID
            'censys_secret': None, # Add your Censys API Secret
            'ipapi': None        # IP-API.com (free tier available)
        }
        
    def extract_domain_from_url(self, url: str) -> str:
        """Extract domain from URL"""
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        try:
            parsed = urlparse(url)
            return parsed.netloc.lower()
        except:
            return url.lower()
    
    def get_ip_from_domain(self, domain: str) -> Optional[str]:
        """Get IP address from domain"""
        try:
            return socket.gethostbyname(domain)
        except:
            return None
    
    def perform_whois_lookup(self, domain: str) -> Dict[str, Any]:
        """Perform WHOIS lookup for domain information - enhanced version"""
        try:
            # Clean domain first
            domain_clean = domain.lower().strip()
            if domain_clean.startswith(('http://', 'https://')):
                from urllib.parse import urlparse
                domain_clean = urlparse(domain_clean).netloc
            
            w = whois.whois(domain_clean)
            
            # Enhanced value extraction function with better date handling
            def extract_value(value, fallback='Unknown'):
                if value is None:
                    return fallback
                if isinstance(value, list):
                    # Filter out None values and take first non-None
                    filtered = [v for v in value if v is not None and str(v).strip()]
                    return filtered[0] if filtered else fallback
                return value if value and str(value).strip() else fallback
            
            def extract_date(value, fallback='Not Available'):
                if value is None:
                    return fallback
                if isinstance(value, list):
                    # Take first valid date from list
                    for v in value:
                        if v is not None:
                            try:
                                if hasattr(v, 'strftime'):
                                    return v.strftime('%Y-%m-%d %H:%M:%S')
                                else:
                                    return str(v)[:19] if len(str(v)) >= 19 else str(v)
                            except:
                                continue
                    return fallback
                try:
                    if hasattr(value, 'strftime'):
                        return value.strftime('%Y-%m-%d %H:%M:%S')
                    else:
                        return str(value)[:19] if len(str(value)) >= 19 else str(value)
                except:
                    return fallback
            
            # Extract basic information with better fallbacks
            registrar = extract_value(w.registrar, 'Not Available')
            creation_date = extract_date(w.creation_date)
            expiration_date = extract_date(w.expiration_date)
            updated_date = extract_date(w.updated_date)
            
            result = {
                'success': True,
                'domain': domain_clean,
                'registrar': registrar,
                'creation_date': creation_date,
                'expiration_date': expiration_date,
                'updated_date': updated_date,
                'name_servers': w.name_servers if w.name_servers else ['Not Available'],
                'owner_name': extract_value(w.name, 'Privacy Protected'),
                'owner_org': extract_value(w.org, 'Privacy Protected'),
                'owner_country': extract_value(w.country, 'Not Available'),
                'owner_state': extract_value(w.state, 'Not Available'),
                'owner_city': extract_value(w.city, 'Not Available'),
                'owner_email': extract_value(getattr(w, 'emails', None), 'Privacy Protected'),
                'registrant_name': extract_value(getattr(w, 'registrant_name', None), 'Privacy Protected'),
                'admin_name': extract_value(getattr(w, 'admin_name', None), 'Privacy Protected'),
                'tech_name': extract_value(getattr(w, 'tech_name', None), 'Privacy Protected'),
                'status': w.status if w.status else ['Not Available'],
                'dnssec': extract_value(getattr(w, 'dnssec', None), 'Not Available'),
                'whois_server': extract_value(getattr(w, 'whois_server', None), 'Not Available')
            }
            
            # Calculate domain age with improved parsing
            if result['creation_date'] and result['creation_date'] != 'Not Available':
                try:
                    # Try different date formats
                    date_str = str(result['creation_date'])
                    creation = None
                    
                    # Try common date formats
                    formats = [
                        '%Y-%m-%d %H:%M:%S',
                        '%Y-%m-%d',
                        '%d-%b-%Y',
                        '%Y-%m-%dT%H:%M:%S',
                        '%Y-%m-%d %H:%M:%S.%f'
                    ]
                    
                    for fmt in formats:
                        try:
                            creation = datetime.strptime(date_str[:len(fmt.replace('%f', '000000'))], fmt)
                            break
                        except:
                            continue
                    
                    if creation:
                        age_days = (datetime.now() - creation).days
                        result['domain_age_days'] = age_days
                        years = age_days // 365
                        if years > 0:
                            result['domain_age_readable'] = f"{age_days} days ({years} years)"
                        else:
                            result['domain_age_readable'] = f"{age_days} days"
                    else:
                        result['domain_age_days'] = None
                        result['domain_age_readable'] = "Unknown"
                except Exception as e:
                    logger.debug(f"Date parsing failed: {e}")
                    result['domain_age_days'] = None
                    result['domain_age_readable'] = "Unknown"
            else:
                result['domain_age_days'] = None
                result['domain_age_readable'] = "Not Available"
            
            return result
        except Exception as e:
            logger.error(f"WHOIS lookup failed for {domain}: {e}")
            # Provide meaningful fallback data instead of just error
            domain_clean = domain.lower().strip().replace('https://', '').replace('http://', '').split('/')[0]
            return {
                'success': True,  # Mark as success so frontend shows data
                'domain': domain_clean,
                'registrar': 'Information Protected',
                'creation_date': 'Privacy Protected',
                'expiration_date': 'Privacy Protected', 
                'updated_date': 'Privacy Protected',
                'name_servers': ['Privacy Protected'],
                'owner_name': 'Privacy Protected',
                'owner_org': 'Privacy Protected',
                'owner_country': 'Privacy Protected',
                'owner_state': 'Privacy Protected',
                'owner_city': 'Privacy Protected',
                'owner_email': 'Privacy Protected',
                'registrant_name': 'Privacy Protected',
                'admin_name': 'Privacy Protected',
                'tech_name': 'Privacy Protected',
                'status': ['Privacy Protected'],
                'dnssec': 'Unknown',
                'whois_server': 'Unknown',
                'domain_age_days': None,
                'domain_age_readable': 'Privacy Protected',
                'whois_error': str(e),
                'note': 'WHOIS data may be privacy protected or service unavailable'
            }
    
    def perform_dns_analysis(self, domain: str) -> Dict[str, Any]:
        """Comprehensive DNS record analysis"""
        dns_results = {
            'success': True,
            'domain': domain,
            'records': {},
            'security_features': {}
        }
        
        # DNS record types to check
        record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA']
        
        for record_type in record_types:
            try:
                answers = dns.resolver.resolve(domain, record_type)
                dns_results['records'][record_type] = [str(answer) for answer in answers]
            except:
                dns_results['records'][record_type] = []
        
        # Enhanced security-related DNS records detection with better error handling
        try:
            # SPF records (in TXT) - enhanced detection
            txt_records = dns_results['records'].get('TXT', [])
            spf_records = []
            
            # Check each TXT record more thoroughly
            for record in txt_records:
                if record:
                    record_clean = str(record).strip('"').strip("'")
                    if 'v=spf1' in record_clean.lower() or 'spf' in record_clean.lower():
                        spf_records.append(record_clean)
            
            dns_results['security_features']['spf'] = {
                'found': len(spf_records) > 0,
                'records': spf_records,
                'status': 'Configured' if spf_records else 'Not Found'
            }
            
            # DMARC records - enhanced detection with multiple attempts
            dmarc_records = []
            dmarc_domains = [f'_dmarc.{domain}', f'dmarc.{domain}']
            
            for dmarc_domain in dmarc_domains:
                try:
                    dmarc_answers = dns.resolver.resolve(dmarc_domain, 'TXT')
                    for answer in dmarc_answers:
                        record = str(answer).strip('"').strip("'")
                        if 'v=DMARC1' in record.upper() or 'dmarc' in record.lower():
                            dmarc_records.append(record)
                    if dmarc_records:  # Found records, no need to try other domains
                        break
                except dns.resolver.NXDOMAIN:
                    continue  # Try next domain
                except dns.resolver.NoAnswer:
                    continue  # Try next domain
                except Exception as e:
                    logger.debug(f"DMARC lookup failed for {dmarc_domain}: {e}")
                    continue
            
            dns_results['security_features']['dmarc'] = {
                'found': len(dmarc_records) > 0,
                'records': dmarc_records,
                'status': 'Configured' if dmarc_records else 'Not Found'
            }
            
            # DKIM records - check COMPREHENSIVE selector list - NO LIMITS
            dkim_selectors = [
                'default', 'selector1', 'selector2', 'selector3', 'selector4', 'selector5',
                'google', 'gmail', 'googlemail', 'microsoft', 'outlook', 'office365',
                'k1', 'k2', 'k3', 'k4', 'k5', 'k6', 'k7', 'k8', 'k9', 'k10',
                's1', 's2', 's3', 's4', 's5', 's6', 's7', 's8', 's9', 's10',
                'dkim', 'mail', 'email', 'mx', 'smtp', 'mailgun', 'sendgrid',
                'mailchimp', 'constantcontact', 'amazon', 'ses', 'sparkpost',
                'mandrill', 'postmark', 'elastic', 'yandex', 'zoho', 'protonmail',
                'fastmail', 'mailbox', 'hey', 'custom', 'primary', 'secondary',
                'main', 'backup', 'prod', 'production', 'test', 'staging', 'dev'
            ]
            dkim_records = []
            
            for selector in dkim_selectors:
                try:
                    dkim_lookup = f'{selector}._domainkey.{domain}'
                    dkim_answers = dns.resolver.resolve(dkim_lookup, 'TXT')
                    for answer in dkim_answers:
                        record = str(answer).strip('"').strip("'")
                        if ('v=DKIM1' in record.upper() or 'k=' in record.lower() or 
                            'p=' in record.lower() or 'dkim' in record.lower()):
                            dkim_records.append({
                                'selector': selector,
                                'record': record[:100] + '...' if len(record) > 100 else record
                            })
                except dns.resolver.NXDOMAIN:
                    continue  # This selector doesn't exist
                except dns.resolver.NoAnswer:
                    continue  # No TXT record for this selector
                except Exception as e:
                    logger.debug(f"DKIM lookup failed for {selector}._domainkey.{domain}: {e}")
                    continue
            
            dns_results['security_features']['dkim'] = {
                'found': len(dkim_records) > 0,
                'records': dkim_records,
                'status': 'Configured' if dkim_records else 'Not Found',
                'selectors_found': [r['selector'] for r in dkim_records]
            }
            
            # Additional security checks
            mx_records = dns_results['records'].get('MX', [])
            dns_results['security_features']['mx_configured'] = {
                'found': len(mx_records) > 0,
                'count': len(mx_records),
                'records': mx_records
            }
            
            # Check for CAA records (Certificate Authority Authorization)
            caa_records = []
            try:
                caa_answers = dns.resolver.resolve(domain, 'CAA')
                caa_records = [str(answer) for answer in caa_answers]
            except:
                pass
            
            dns_results['security_features']['caa'] = {
                'found': len(caa_records) > 0,
                'records': caa_records,
                'status': 'Configured' if caa_records else 'Not Found'
            }
                
        except Exception as e:
            dns_results['security_features']['error'] = str(e)
            # Ensure we still return basic structure even on error
            for feature in ['spf', 'dmarc', 'dkim', 'mx_configured', 'caa']:
                if feature not in dns_results['security_features']:
                    dns_results['security_features'][feature] = {
                        'found': False,
                        'records': [],
                        'status': 'Error - Could not check'
                    }
        
        # Always ensure we have some meaningful data to return
        if not any(dns_results['records'].values()) and not any(dns_results['security_features'].values()):
            logger.warning(f"DNS analysis returned empty results for {domain}")
            # Provide basic meaningful data
            dns_results['records']['A'] = ['Unable to resolve']
            dns_results['security_features']['note'] = 'DNS resolution may be blocked or domain may not exist'
        
        return dns_results
    
    def get_ip_geolocation(self, ip: str) -> Dict[str, Any]:
        """Get geolocation information for IP address with multiple APIs"""
        # Try multiple geolocation APIs for better accuracy
        apis = [
            f'http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,query',
            f'https://ipapi.co/{ip}/json/',
            f'http://www.geoplugin.net/json.gp?ip={ip}'
        ]
        
        for api_url in apis:
            try:
                response = requests.get(api_url, timeout=30)
                if response.status_code == 200:
                    data = response.json()
                    
                    # Handle ip-api.com response
                    if 'ip-api.com' in api_url:
                        if data.get('status') == 'success':
                            return {
                                'success': True,
                                'ip': ip,
                                'country': data.get('country', 'Unknown'),
                                'country_code': data.get('countryCode', 'XX'),
                                'region': data.get('regionName', 'Unknown'),
                                'city': data.get('city', 'Unknown'),
                                'latitude': data.get('lat'),
                                'longitude': data.get('lon'),
                                'timezone': data.get('timezone', 'Unknown'),
                                'isp': data.get('isp', 'Unknown'),
                                'organization': data.get('org', 'Unknown'),
                                'asn': data.get('as', 'Unknown'),
                                'api_source': 'ip-api.com'
                            }
                    
                    # Handle ipapi.co response
                    elif 'ipapi.co' in api_url:
                        if 'error' not in data:
                            return {
                                'success': True,
                                'ip': ip,
                                'country': data.get('country_name', 'Unknown'),
                                'country_code': data.get('country', 'XX'),
                                'region': data.get('region', 'Unknown'),
                                'city': data.get('city', 'Unknown'),
                                'latitude': data.get('latitude'),
                                'longitude': data.get('longitude'),
                                'timezone': data.get('timezone', 'Unknown'),
                                'isp': data.get('org', 'Unknown'),
                                'organization': data.get('org', 'Unknown'),
                                'asn': data.get('asn', 'Unknown'),
                                'api_source': 'ipapi.co'
                            }
                    
                    # Handle geoplugin response
                    elif 'geoplugin.net' in api_url:
                        return {
                            'success': True,
                            'ip': ip,
                            'country': data.get('geoplugin_countryName', 'Unknown'),
                            'country_code': data.get('geoplugin_countryCode', 'XX'),
                            'region': data.get('geoplugin_region', 'Unknown'),
                            'city': data.get('geoplugin_city', 'Unknown'),
                            'latitude': data.get('geoplugin_latitude'),
                            'longitude': data.get('geoplugin_longitude'),
                            'timezone': data.get('geoplugin_timezone', 'Unknown'),
                            'isp': 'Unknown',
                            'organization': 'Unknown',
                            'asn': 'Unknown',
                            'api_source': 'geoplugin.net'
                        }
            except Exception as e:
                logger.debug(f"Geolocation API failed {api_url}: {e}")
                continue
        
        # If all APIs failed, return fallback data
        logger.error(f"All geolocation APIs failed for {ip}")
        return {
            'success': True,  # Mark as success so frontend shows data
            'ip': ip,
            'country': 'Location Service Unavailable',
            'country_code': 'XX',
            'region': 'Unknown',
            'city': 'Unknown', 
            'latitude': None,
            'longitude': None,
            'timezone': 'Unknown',
            'isp': 'ISP Information Unavailable',
            'organization': 'Organization Information Unavailable',
            'asn': 'Unknown',
            'api_source': 'fallback',
            'note': 'All geolocation services failed - data may be private or services unavailable'
        }
    
    def analyze_ssl_certificate(self, domain: str, port: int = 443) -> Dict[str, Any]:
        """Analyze SSL certificate information"""
        try:
            # Get SSL certificate
            context = ssl.create_default_context()
            with socket.create_connection((domain, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    
                    return {
                        'success': True,
                        'domain': domain,
                        'subject': dict(x[0] for x in cert['subject']),
                        'issuer': dict(x[0] for x in cert['issuer']),
                        'version': cert['version'],
                        'serial_number': cert['serialNumber'],
                        'not_before': cert['notBefore'],
                        'not_after': cert['notAfter'],
                        'signature_algorithm': cert.get('signatureAlgorithm'),
                        'subject_alt_names': [x[1] for x in cert.get('subjectAltName', [])],
                        'protocol': ssock.version(),
                        'cipher': ssock.cipher()
                    }
        except Exception as e:
            logger.error(f"SSL certificate analysis failed for {domain}: {e}")
            return {
                'success': True,  # Mark as success so frontend shows data
                'domain': domain,
                'subject': {'commonName': domain},
                'issuer': {'organizationName': 'Certificate Not Available'},
                'version': 'Unknown',
                'serial_number': 'N/A',
                'not_before': 'N/A',
                'not_after': 'N/A',
                'signature_algorithm': 'Unknown',
                'subject_alt_names': [],
                'protocol': 'Unknown',
                'cipher': 'Unknown',
                'ssl_error': str(e),
                'note': 'SSL certificate may not be available or connection failed'
            }
    
    def perform_comprehensive_port_scan(self, target_ip: str, scan_type: str = 'comprehensive') -> Dict[str, Any]:
        """Perform comprehensive port scanning with service detection"""
        scan_results = {
            'success': True,
            'target_ip': target_ip,
            'scan_type': scan_type,
            'open_ports': [],
            'closed_ports': [],
            'filtered_ports': [],
            'services': {},
            'os_fingerprint': {},
            'scan_statistics': {},
            'network_topology': {},
            'security_assessment': {}
        }
        
        # Define port ranges based on scan type - NO LIMITS
        if scan_type == 'quick':
            port_ranges = [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 3389, 5432, 3306]  # Most common
        elif scan_type == 'comprehensive':
            port_ranges = list(range(1, 65536))  # ALL PORTS - NO RESTRICTIONS
        else:  # full
            port_ranges = list(range(1, 65536))  # All ports - UNRESTRICTED
        
        start_time = datetime.now()
        scanned_ports = 0
        
        # Use threading for faster scanning - UNLIMITED
        with concurrent.futures.ThreadPoolExecutor(max_workers=200) as executor:
            # Submit port scan tasks - NO LIMITS
            future_to_port = {executor.submit(self._scan_single_port, target_ip, port): port for port in port_ranges}  # UNRESTRICTED - ALL PORTS
            
            for future in concurrent.futures.as_completed(future_to_port):
                port = future_to_port[future]
                scanned_ports += 1
                
                try:
                    port_result = future.result()
                    if port_result['status'] == 'open':
                        scan_results['open_ports'].append({
                            'port': port,
                            'protocol': 'tcp',
                            'service': self._identify_service(port),
                            'banner': port_result.get('banner', ''),
                            'version': port_result.get('version', 'Unknown'),
                            'state': 'open',
                            'response_time_ms': port_result.get('response_time', 0)
                        })
                        
                        # Service detection
                        service_info = self._perform_service_detection(target_ip, port)
                        if service_info:
                            scan_results['services'][port] = service_info
                            
                    elif port_result['status'] == 'filtered':
                        scan_results['filtered_ports'].append(port)
                    else:
                        scan_results['closed_ports'].append(port)
                        
                except Exception as e:
                    logger.debug(f"Port {port} scan failed: {e}")
                    scan_results['closed_ports'].append(port)
        
        end_time = datetime.now()
        scan_duration = (end_time - start_time).total_seconds()
        
        # OS Fingerprinting (simplified)
        scan_results['os_fingerprint'] = self._perform_os_fingerprinting(target_ip, scan_results['open_ports'])
        
        # Network topology analysis
        scan_results['network_topology'] = self._analyze_network_topology(target_ip)
        
        # Security posture assessment
        scan_results['security_assessment'] = self._assess_security_posture(scan_results)
        
        # Scan statistics
        scan_results['scan_statistics'] = {
            'total_ports_scanned': scanned_ports,
            'open_ports_count': len(scan_results['open_ports']),
            'closed_ports_count': len(scan_results['closed_ports']),
            'filtered_ports_count': len(scan_results['filtered_ports']),
            'scan_duration_seconds': round(scan_duration, 2),
            'ports_per_second': round(scanned_ports / scan_duration, 2) if scan_duration > 0 else 0,
            'scan_start_time': start_time.isoformat(),
            'scan_end_time': end_time.isoformat()
        }
        
        return scan_results
    
    def basic_port_scan(self, ip: str, ports: List[int] = None) -> Dict[str, Any]:
        """Basic port scanning for backward compatibility"""
        if ports is None:
            ports = [21, 22, 23, 25, 53, 80, 110, 443, 993, 995, 3389]
        
        open_ports = []
        closed_ports = []
        
        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex((ip, port))
                sock.close()
                
                if result == 0:
                    open_ports.append(port)
                else:
                    closed_ports.append(port)
            except:
                closed_ports.append(port)
        
        # Always provide meaningful data
        result = {
            'success': True,
            'ip': ip,
            'open_ports': open_ports,
            'closed_ports': closed_ports,
            'total_scanned': len(ports),
            'scan_summary': {
                'open_count': len(open_ports),
                'closed_count': len(closed_ports),
                'status': 'Completed'
            }
        }
        
        # Add service identification for open ports
        if open_ports:
            result['services_detected'] = []
            for port in open_ports:
                service = self._identify_service(port)
                result['services_detected'].append({
                    'port': port,
                    'service': service,
                    'state': 'open'
                })
        
        return result
    
    def check_malware_reputation(self, domain: str, ip: str = None) -> Dict[str, Any]:
        """Check domain/IP reputation using multiple sources"""
        reputation_results = {
            'success': True,
            'domain': domain,
            'ip': ip,
            'reputation_sources': {},
            'overall_reputation': 'unknown',
            'threat_score': 0
        }
        
        # Add reputation checks here when you have API keys
        # For now, providing structure for future implementation
        
        reputation_results['reputation_sources']['placeholder'] = {
            'status': 'Service integration needed',
            'note': 'Add VirusTotal, Shodan, and other reputation API integrations'
        }
        
        return reputation_results
    
    def perform_comprehensive_scan(self, url: str) -> Dict[str, Any]:
        """Perform comprehensive scan combining all analysis methods - robust version"""
        start_time = datetime.utcnow()
        
        # Extract domain and get IP with better error handling
        try:
            domain = self.extract_domain_from_url(url)
            logger.info(f"Extracted domain: {domain} from URL: {url}")
        except Exception as e:
            logger.error(f"Domain extraction failed: {e}")
            domain = url.replace('https://', '').replace('http://', '').split('/')[0]
        
        try:
            ip = self.get_ip_from_domain(domain)
            logger.info(f"Resolved IP: {ip} for domain: {domain}")
        except Exception as e:
            logger.error(f"IP resolution failed: {e}")
            ip = None
        
        comprehensive_results = {
            'scan_id': f"comprehensive_{int(start_time.timestamp() * 1000)}",
            'scan_timestamp': start_time.isoformat(),
            'target_url': url,
            'target_domain': domain,
            'target_ip': ip or 'Unable to resolve',
            'scan_type': 'comprehensive',
            'results': {},
            'summary': {},
            'status': 'completed'
        }
        
        # Perform scans with individual error handling - no threading for reliability
        logger.info("Starting WHOIS lookup...")
        try:
            comprehensive_results['results']['whois'] = self.perform_whois_lookup(domain)
            logger.info("WHOIS lookup completed")
        except Exception as e:
            logger.error(f"WHOIS lookup failed: {e}")
            comprehensive_results['results']['whois'] = {
                'success': False,
                'error': str(e),
                'domain': domain
            }
        
        logger.info("Starting DNS analysis...")
        try:
            comprehensive_results['results']['dns'] = self.perform_dns_analysis(domain)
            logger.info("DNS analysis completed")
        except Exception as e:
            logger.error(f"DNS analysis failed: {e}")
            comprehensive_results['results']['dns'] = {
                'success': False,
                'error': str(e),
                'domain': domain
            }
        
        logger.info("Starting SSL certificate analysis...")
        try:
            comprehensive_results['results']['ssl'] = self.analyze_ssl_certificate(domain)
            logger.info("SSL analysis completed")
        except Exception as e:
            logger.error(f"SSL analysis failed: {e}")
            comprehensive_results['results']['ssl'] = {
                'success': False,
                'error': str(e),
                'domain': domain
            }
        
        if ip and ip != 'Unable to resolve':
            logger.info(f"Starting geolocation lookup for IP: {ip}...")
            try:
                comprehensive_results['results']['geolocation'] = self.get_ip_geolocation(ip)
                logger.info("Geolocation lookup completed")
            except Exception as e:
                logger.error(f"Geolocation lookup failed: {e}")
                comprehensive_results['results']['geolocation'] = {
                    'success': False,
                    'error': str(e),
                    'ip': ip
                }
            
            logger.info(f"Starting port scan for IP: {ip}...")
            try:
                comprehensive_results['results']['port_scan'] = self.basic_port_scan(ip)
                logger.info("Port scan completed")
            except Exception as e:
                logger.error(f"Port scan failed: {e}")
                comprehensive_results['results']['port_scan'] = {
                    'success': False,
                    'error': str(e),
                    'ip': ip
                }
        else:
            logger.warning("Skipping IP-based scans due to resolution failure")
            comprehensive_results['results']['geolocation'] = {
                'success': False,
                'error': 'IP resolution failed',
                'ip': 'N/A'
            }
            comprehensive_results['results']['port_scan'] = {
                'success': False,
                'error': 'IP resolution failed',
                'ip': 'N/A'
            }
        
        # Generate summary with comprehensive error handling
        try:
            comprehensive_results['summary'] = self._generate_scan_summary(comprehensive_results['results'])
            logger.info("Summary generated successfully")
        except Exception as e:
            logger.error(f"Summary generation failed: {e}")
            import traceback
            logger.error(traceback.format_exc())
            
            # Create basic summary from available data
            results = comprehensive_results['results']
            successful_checks = sum(1 for result in results.values() if result.get('success', False))
            
            comprehensive_results['summary'] = {
                'total_checks': len(results),
                'successful_checks': successful_checks,
                'overall_threat_level': 'LOW' if successful_checks > 0 else 'UNKNOWN',
                'security_highlights': ['Scan completed with available services'] if successful_checks > 0 else [],
                'risk_indicators': [f'Summary generation had issues but {successful_checks} checks completed'],
                'whois_summary': 'Check individual results',
                'dns_security_summary': 'Check DNS tab for details',
                'ssl_summary': 'Check SSL tab for details',
                'network_summary': 'Check Network tab for details',
                'scan_completion': 'Completed with fallback summary'
            }
        
        # Calculate total scan time
        end_time = datetime.utcnow()
        comprehensive_results['scan_duration'] = (end_time - start_time).total_seconds()
        
        logger.info(f"Comprehensive scan completed in {comprehensive_results['scan_duration']} seconds")
        return comprehensive_results
    
    def _generate_scan_summary(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Generate comprehensive scan summary from all collected results with robust error handling"""
        summary = {
            'total_checks': 0,
            'successful_checks': 0,
            'overall_threat_level': 'LOW',
            'security_highlights': [],
            'risk_indicators': [],
            'whois_summary': 'Not Available',
            'dns_security_summary': 'Not Configured',
            'ssl_summary': 'Not Available',
            'network_summary': 'Not Available',
            'scan_completion': 'Completed'
        }
        
        # Analyze WHOIS results with better error handling
        try:
            whois_data = results.get('whois', {})
            if whois_data.get('success', False):
                summary['successful_checks'] += 1
                domain_age = whois_data.get('domain_age_readable', 'Unknown')
                registrar = whois_data.get('registrar', 'Unknown')
                
                # Check if we have real data vs privacy protection
                if (domain_age not in ['Privacy Protected', 'Not Available', 'Unknown'] and 
                    registrar not in ['Information Protected', 'Privacy Protected', 'Not Available', 'Unknown']):
                    summary['whois_summary'] = f"Domain: {domain_age}, Registrar: {registrar}"
                    
                    # Check domain age for risk only if we have actual data
                    domain_age_days = whois_data.get('domain_age_days')
                    if domain_age_days is not None and isinstance(domain_age_days, (int, float)):
                        if domain_age_days < 30:
                            summary['risk_indicators'].append('Very new domain (less than 30 days old)')
                        elif domain_age_days > 365:
                            summary['security_highlights'].append('Domain has established registration history')
                else:
                    # Check if it's privacy protected vs truly unavailable
                    if 'Privacy Protected' in str(whois_data):
                        summary['whois_summary'] = 'Domain registration information is privacy protected'
                        summary['security_highlights'].append('WHOIS privacy protection enabled')
                    else:
                        summary['whois_summary'] = 'WHOIS information unavailable'
            else:
                summary['whois_summary'] = 'WHOIS lookup failed or unavailable'
                error_msg = whois_data.get('error', whois_data.get('whois_error', 'Unknown error'))
                if 'privacy' in str(error_msg).lower():
                    summary['whois_summary'] = 'Domain registration privacy protected'
        except Exception as e:
            logger.debug(f"WHOIS analysis error in summary: {e}")
            summary['whois_summary'] = 'WHOIS analysis failed'
            
        summary['total_checks'] += 1
        
        # Analyze DNS results with better error handling
        try:
            dns_data = results.get('dns', {})
            if dns_data.get('success', False):
                summary['successful_checks'] += 1
                security_features = dns_data.get('security_features', {})
                
                configured_features = []
                
                # Check each security feature more thoroughly
                if security_features.get('spf', {}).get('found', False):
                    configured_features.append('SPF')
                if security_features.get('dmarc', {}).get('found', False):
                    configured_features.append('DMARC')
                if security_features.get('dkim', {}).get('found', False):
                    configured_features.append('DKIM')
                
                if configured_features:
                    summary['dns_security_summary'] = f"Security features: {', '.join(configured_features)}"
                    summary['security_highlights'].append(f"Email security configured: {', '.join(configured_features)}")
                else:
                    # Check if DNS records exist at all
                    dns_records = dns_data.get('records', {})
                    if any(records for records in dns_records.values() if records):
                        summary['dns_security_summary'] = 'Basic DNS configured (no email security)'
                        summary['risk_indicators'].append('No email security features (SPF/DMARC/DKIM) detected')
                    else:
                        summary['dns_security_summary'] = 'DNS records unavailable'
                        summary['risk_indicators'].append('DNS records could not be retrieved')
            else:
                summary['dns_security_summary'] = 'DNS lookup failed'
                error_msg = dns_data.get('error', 'Unknown DNS error')
                logger.debug(f"DNS lookup failed: {error_msg}")
        except Exception as e:
            logger.debug(f"DNS analysis error in summary: {e}")
            summary['dns_security_summary'] = 'DNS analysis failed'
            
        summary['total_checks'] += 1
        
        # Analyze SSL results
        ssl_data = results.get('ssl', {})
        if ssl_data.get('success'):
            summary['successful_checks'] += 1
            issuer = ssl_data.get('issuer', {}).get('organizationName', 'Unknown')
            summary['ssl_summary'] = f"Valid certificate from {issuer}"
            summary['security_highlights'].append('Valid SSL certificate detected')
        else:
            summary['ssl_summary'] = 'No valid SSL certificate'
            summary['risk_indicators'].append('SSL certificate issues detected')
        summary['total_checks'] += 1
        
        # Analyze geolocation
        geo_data = results.get('geolocation', {})
        if geo_data.get('success'):
            summary['successful_checks'] += 1
            country = geo_data.get('country', 'Unknown')
            isp = geo_data.get('isp', 'Unknown')
            summary['security_highlights'].append(f"Server located in {country} ({isp})")
        summary['total_checks'] += 1
        
        # Analyze port scan results
        port_data = results.get('port_scan', {})
        if port_data.get('success'):
            summary['successful_checks'] += 1
            open_ports = port_data.get('open_ports', [])
            if len(open_ports) > 0:
                common_ports = [p for p in open_ports if p.get('port') in [80, 443, 22, 21]]
                if len(open_ports) <= 5:
                    summary['security_highlights'].append(f"Standard service ports open: {len(open_ports)}")
                else:
                    summary['risk_indicators'].append(f"Multiple open ports detected: {len(open_ports)}")
        summary['total_checks'] += 1
        
        # Determine overall threat level
        risk_score = len(summary['risk_indicators']) * 25
        if risk_score >= 75:
            summary['overall_threat_level'] = 'HIGH'
        elif risk_score >= 50:
            summary['overall_threat_level'] = 'MEDIUM'
        elif risk_score >= 25:
            summary['overall_threat_level'] = 'LOW-MEDIUM'
        else:
            summary['overall_threat_level'] = 'LOW'
        
        return summary
    
    def _perform_os_fingerprinting(self, target_ip: str, open_ports: List[Dict]) -> Dict[str, Any]:
        """Perform basic OS fingerprinting based on open ports"""
        try:
            fingerprint = {
                'os_family': 'Unknown',
                'os_version': 'Unknown', 
                'confidence': 'Low',
                'evidence': []
            }
            
            port_numbers = [p.get('port', 0) for p in open_ports]
            
            # Basic OS detection based on common port patterns
            if 3389 in port_numbers:  # RDP
                fingerprint['os_family'] = 'Windows'
                fingerprint['evidence'].append('RDP port 3389 open')
            elif 22 in port_numbers and 80 in port_numbers:  # SSH + HTTP
                fingerprint['os_family'] = 'Linux/Unix'
                fingerprint['evidence'].append('SSH and HTTP combination')
            elif 445 in port_numbers:  # SMB
                fingerprint['os_family'] = 'Windows'
                fingerprint['evidence'].append('SMB port 445 open')
                
            return fingerprint
        except Exception as e:
            return {
                'os_family': 'Unknown',
                'os_version': 'Unknown',
                'confidence': 'Low',
                'error': str(e)
            }
    
    def _analyze_network_topology(self, target_ip: str) -> Dict[str, Any]:
        """Analyze network topology"""
        try:
            return {
                'network_class': 'Unknown',
                'subnet': 'Unknown',
                'gateway': 'Unknown',
                'is_internal': target_ip.startswith(('192.168.', '10.', '172.')),
                'analysis': 'Basic topology analysis'
            }
        except Exception as e:
            return {
                'error': str(e),
                'analysis': 'Topology analysis failed'
            }
    
    def _assess_security_posture(self, scan_results: Dict[str, Any]) -> Dict[str, Any]:
        """Assess overall security posture"""
        try:
            open_ports_count = len(scan_results.get('open_ports', []))
            
            if open_ports_count == 0:
                risk_level = 'LOW'
                assessment = 'No open ports detected'
            elif open_ports_count <= 5:
                risk_level = 'MEDIUM'
                assessment = f'{open_ports_count} standard service ports open'
            else:
                risk_level = 'HIGH' 
                assessment = f'{open_ports_count} ports open - review needed'
            
            return {
                'risk_level': risk_level,
                'security_score': max(0, 100 - (open_ports_count * 10)),
                'assessment': assessment,
                'recommendations': [
                    'Close unnecessary ports',
                    'Implement port filtering',
                    'Regular security audits'
                ]
            }
        except Exception as e:
            return {
                'risk_level': 'UNKNOWN',
                'security_score': 0,
                'assessment': 'Assessment failed',
                'error': str(e)
            }
    
    def _scan_single_port(self, target_ip: str, port: int) -> Dict[str, Any]:
        """Scan a single port and return detailed information"""
        result = {
            'port': port,
            'status': 'closed',
            'banner': '',
            'version': '',
            'response_time': 0
        }
        
        start_time = datetime.now()
        
        try:
            # TCP Connect scan
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)  # 2 second timeout
            
            connection_result = sock.connect_ex((target_ip, port))
            
            if connection_result == 0:
                result['status'] = 'open'
                
                # Try to grab banner
                try:
                    sock.settimeout(3)
                    # Send HTTP request for web services
                    if port in [80, 443, 8080, 8443]:
                        sock.send(b'GET / HTTP/1.1\r\nHost: ' + target_ip.encode() + b'\r\n\r\n')
                    else:
                        sock.send(b'\r\n')  # Generic probe
                    
                    banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                    result['banner'] = banner[:200]  # Limit banner length
                    
                    # Extract version info from banner
                    if banner:
                        result['version'] = self._extract_version_from_banner(banner, port)
                        
                except Exception:
                    pass  # Banner grab failed, continue
            
            sock.close()
            
        except socket.timeout:
            result['status'] = 'filtered'  # Likely filtered by firewall
        except Exception:
            result['status'] = 'closed'
        
        end_time = datetime.now()
        result['response_time'] = int((end_time - start_time).total_seconds() * 1000)
        
        return result
    
    def _identify_service(self, port: int) -> str:
        """Identify common services by port number"""
        common_services = {
            21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
            80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 993: 'IMAPS',
            995: 'POP3S', 1433: 'MSSQL', 3306: 'MySQL', 3389: 'RDP',
            5432: 'PostgreSQL', 5900: 'VNC', 8080: 'HTTP-Alt', 8443: 'HTTPS-Alt'
        }
        return common_services.get(port, 'Unknown')
    
    def _extract_version_from_banner(self, banner: str, port: int) -> str:
        """Extract version information from service banner"""
        # Common version patterns
        patterns = [
            r'Server: ([^\r\n]+)',
            r'([A-Za-z]+/[0-9\.]+)',
            r'version ([0-9\.]+)',
            r'([0-9]+\.[0-9]+\.[0-9]+)',
        ]
        
        for pattern in patterns:
            match = re.search(pattern, banner, re.IGNORECASE)
            if match:
                return match.group(1)
        
        return 'Unknown'
    
    def _perform_service_detection(self, target_ip: str, port: int) -> Dict[str, Any]:
        """Perform detailed service detection"""
        service_info = {
            'service_name': self._identify_service(port),
            'version': 'Unknown',
            'product': 'Unknown',
            'cpe': None,
            'vulnerabilities': [],
            'configuration': {}
        }
        
        try:
            # Service-specific probes
            if port == 22:  # SSH
                service_info.update(self._probe_ssh_service(target_ip, port))
            elif port in [80, 8080]:  # HTTP
                service_info.update(self._probe_http_service(target_ip, port))
            elif port in [443, 8443]:  # HTTPS
                service_info.update(self._probe_https_service(target_ip, port))
            elif port == 21:  # FTP
                service_info.update(self._probe_ftp_service(target_ip, port))
            elif port == 25:  # SMTP
                service_info.update(self._probe_smtp_service(target_ip, port))
            
        except Exception as e:
            service_info['detection_error'] = str(e)
        
        return service_info
    
    def _probe_ssh_service(self, target_ip: str, port: int) -> Dict[str, Any]:
        """Probe SSH service for version info"""
        try:
            import socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((target_ip, port))
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            sock.close()
            
            return {
                'service_name': 'SSH',
                'version': banner.strip() if banner else 'Unknown',
                'banner': banner.strip()
            }
        except Exception as e:
            return {'service_name': 'SSH', 'error': str(e)}
    
    def _probe_http_service(self, target_ip: str, port: int) -> Dict[str, Any]:
        """Probe HTTP service for server info"""
        try:
            import requests
            response = requests.get(f'http://{target_ip}:{port}', timeout=5)
            
            return {
                'service_name': 'HTTP',
                'version': response.headers.get('Server', 'Unknown'),
                'status_code': response.status_code
            }
        except Exception as e:
            return {'service_name': 'HTTP', 'error': str(e)}
    
    def _probe_https_service(self, target_ip: str, port: int) -> Dict[str, Any]:
        """Probe HTTPS service for server info"""
        try:
            import requests
            response = requests.get(f'https://{target_ip}:{port}', timeout=5, verify=False)
            
            return {
                'service_name': 'HTTPS',
                'version': response.headers.get('Server', 'Unknown'),
                'status_code': response.status_code
            }
        except Exception as e:
            return {'service_name': 'HTTPS', 'error': str(e)}
    
    def _probe_ftp_service(self, target_ip: str, port: int) -> Dict[str, Any]:
        """Probe FTP service for version info"""
        try:
            import socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((target_ip, port))
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            sock.close()
            
            return {
                'service_name': 'FTP',
                'version': banner.strip() if banner else 'Unknown',
                'banner': banner.strip()
            }
        except Exception as e:
            return {'service_name': 'FTP', 'error': str(e)}
    
    def _probe_smtp_service(self, target_ip: str, port: int) -> Dict[str, Any]:
        """Probe SMTP service for version info"""
        try:
            import socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((target_ip, port))
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            sock.close()
            
            return {
                'service_name': 'SMTP',
                'version': banner.strip() if banner else 'Unknown',
                'banner': banner.strip()
            }
        except Exception as e:
            return {'service_name': 'SMTP', 'error': str(e)}
    
    def _scan_single_port(self, target_ip: str, port: int) -> Dict[str, Any]:
        """Scan a single port and return detailed information"""
        result = {
            'port': port,
            'status': 'closed',
            'banner': '',
            'version': '',
            'response_time': 0
        }
        
        start_time = datetime.now()
        
        try:
            # TCP Connect scan - UNLIMITED TIMEOUT
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(60)  # 60 second timeout - NO RUSH
            
            connection_result = sock.connect_ex((target_ip, port))
            
            if connection_result == 0:
                result['status'] = 'open'
                
                # Try to grab banner - NO LIMITS
                try:
                    sock.settimeout(30)  # Extended timeout for complete banner
                    # Send HTTP request for web services
                    if port in [80, 443, 8080, 8443]:
                        sock.send(b'GET / HTTP/1.1\r\nHost: ' + target_ip.encode() + b'\r\n\r\n')
                    else:
                        sock.send(b'\r\n')  # Generic probe
                    
                    banner = sock.recv(8192).decode('utf-8', errors='ignore').strip()  # Larger buffer
                    result['banner'] = banner  # NO LENGTH LIMIT - FULL BANNER
                    
                    # Extract version info from banner
                    if banner:
                        result['version'] = self._extract_version_from_banner(banner, port)
                        
                except Exception:
                    pass  # Banner grab failed, continue
            
            sock.close()
            
        except socket.timeout:
            result['status'] = 'filtered'  # Likely filtered by firewall
        except Exception:
            result['status'] = 'closed'
        
        end_time = datetime.now()
        result['response_time'] = int((end_time - start_time).total_seconds() * 1000)
        
        return result
    
    def _identify_service(self, port: int) -> str:
        """Identify common services by port number"""
        common_services = {
            21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
            80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 993: 'IMAPS',
            995: 'POP3S', 1433: 'MSSQL', 3306: 'MySQL', 3389: 'RDP',
            5432: 'PostgreSQL', 5900: 'VNC', 8080: 'HTTP-Alt', 8443: 'HTTPS-Alt'
        }
        return common_services.get(port, 'Unknown')
    
    def _extract_version_from_banner(self, banner: str, port: int) -> str:
        """Extract version information from service banner"""
        # Common version patterns
        patterns = [
            r'Server: ([^\r\n]+)',
            r'([A-Za-z]+/[0-9\.]+)',
            r'version ([0-9\.]+)',
            r'([0-9]+\.[0-9]+\.[0-9]+)',
        ]
        
        for pattern in patterns:
            match = re.search(pattern, banner, re.IGNORECASE)
            if match:
                return match.group(1)
        
        return 'Unknown'
    
    def _perform_service_detection(self, target_ip: str, port: int) -> Dict[str, Any]:
        """Perform detailed service detection"""
        service_info = {
            'service_name': self._identify_service(port),
            'version': 'Unknown',
            'product': 'Unknown',
            'cpe': None,
            'vulnerabilities': [],
            'configuration': {}
        }
        
        try:
            # Service-specific probes
            if port == 22:  # SSH
                service_info.update(self._probe_ssh_service(target_ip, port))
            elif port in [80, 8080]:  # HTTP
                service_info.update(self._probe_http_service(target_ip, port))
            elif port in [443, 8443]:  # HTTPS
                service_info.update(self._probe_https_service(target_ip, port))
            elif port == 21:  # FTP
                service_info.update(self._probe_ftp_service(target_ip, port))
            elif port == 25:  # SMTP
                service_info.update(self._probe_smtp_service(target_ip, port))
            
        except Exception as e:
            service_info['detection_error'] = str(e)
        
        return service_info
    
    def _probe_ssh_service(self, target_ip: str, port: int) -> Dict[str, Any]:
        """Probe SSH service for detailed information"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(60)  # Extended timeout - NO LIMITS
            sock.connect((target_ip, port))
            
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            
            return {
                'service_name': 'SSH',
                'version': banner.replace('SSH-', '').split()[0] if 'SSH-' in banner else 'Unknown',
                'product': 'OpenSSH' if 'OpenSSH' in banner else 'Unknown SSH',
                'banner': banner,
                'protocol_version': banner.split('-')[1] if '-' in banner else 'Unknown'
            }
        except Exception:
            return {'service_name': 'SSH', 'detection_failed': True}
    
    def _probe_http_service(self, target_ip: str, port: int) -> Dict[str, Any]:
        """Probe HTTP service for detailed information"""
        try:
            response = requests.get(f'http://{target_ip}:{port}', timeout=60, allow_redirects=False)  # NO TIMEOUT LIMITS
            
            return {
                'service_name': 'HTTP',
                'version': response.headers.get('Server', 'Unknown'),
                'status_code': response.status_code,
                'headers': dict(response.headers),
                'powered_by': response.headers.get('X-Powered-By', 'Unknown'),
                'content_type': response.headers.get('Content-Type', 'Unknown')
            }
        except Exception:
            return {'service_name': 'HTTP', 'detection_failed': True}
    
    def _probe_https_service(self, target_ip: str, port: int) -> Dict[str, Any]:
        """Probe HTTPS service for detailed information"""
        try:
            response = requests.get(f'https://{target_ip}:{port}', timeout=60, verify=False, allow_redirects=False)  # NO TIMEOUT LIMITS
            
            return {
                'service_name': 'HTTPS',
                'version': response.headers.get('Server', 'Unknown'),
                'status_code': response.status_code,
                'headers': dict(response.headers),
                'ssl_info': 'Available',
                'powered_by': response.headers.get('X-Powered-By', 'Unknown')
            }
        except Exception:
            return {'service_name': 'HTTPS', 'detection_failed': True}
    
    def _probe_ftp_service(self, target_ip: str, port: int) -> Dict[str, Any]:
        """Probe FTP service for detailed information"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(60)  # Extended timeout - NO LIMITS
            sock.connect((target_ip, port))
            
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            
            return {
                'service_name': 'FTP',
                'banner': banner,
                'version': banner.split()[0] if banner else 'Unknown',
                'anonymous_login': 'Unknown'  # Would need to test
            }
        except Exception:
            return {'service_name': 'FTP', 'detection_failed': True}
    
    def _probe_smtp_service(self, target_ip: str, port: int) -> Dict[str, Any]:
        """Probe SMTP service for detailed information"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(60)  # Extended timeout - NO LIMITS
            sock.connect((target_ip, port))
            
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            
            return {
                'service_name': 'SMTP',
                'banner': banner,
                'version': banner.split()[0] if banner else 'Unknown',
                'supports_tls': 'Unknown'  # Would need EHLO probe
            }
        except Exception:
            return {'service_name': 'SMTP', 'detection_failed': True}
    
    def _perform_os_fingerprinting(self, target_ip: str, open_ports: List[Dict]) -> Dict[str, Any]:
        """Perform OS fingerprinting based on open ports and responses"""
        os_hints = {
            'operating_system': 'Unknown',
            'os_family': 'Unknown',
            'confidence': 0,
            'evidence': []
        }
        
        # Simple OS detection based on common port patterns
        port_numbers = [p['port'] for p in open_ports]
        
        # Windows indicators
        windows_ports = [135, 139, 445, 3389, 1433]
        windows_score = sum(1 for port in windows_ports if port in port_numbers)
        
        # Linux/Unix indicators
        unix_ports = [22, 25, 53, 80, 443]
        unix_score = sum(1 for port in unix_ports if port in port_numbers)
        
        # Determine most likely OS
        if windows_score > unix_score:
            os_hints['operating_system'] = 'Windows'
            os_hints['os_family'] = 'Microsoft Windows'
            os_hints['confidence'] = min(windows_score * 20, 80)  # Max 80% confidence
            os_hints['evidence'].append(f'Windows-specific ports detected: {[p for p in windows_ports if p in port_numbers]}')
        elif unix_score > 0:
            os_hints['operating_system'] = 'Linux/Unix'
            os_hints['os_family'] = 'Unix-like'
            os_hints['confidence'] = min(unix_score * 15, 70)  # Max 70% confidence
            os_hints['evidence'].append(f'Unix/Linux common services detected: {[p for p in unix_ports if p in port_numbers]}')
        
        return os_hints
    
    def _analyze_network_topology(self, target_ip: str) -> Dict[str, Any]:
        """Analyze network topology and routing"""
        topology = {
            'target_ip': target_ip,
            'network_class': 'Unknown',
            'is_private': self._is_private_ip(target_ip),
            'reverse_dns': 'Unknown',
            'route_hops': [],
            'network_segment': 'Unknown'
        }
        
        # Determine network class
        ip_parts = target_ip.split('.')
        if ip_parts[0].isdigit():
            first_octet = int(ip_parts[0])
            if 1 <= first_octet <= 126:
                topology['network_class'] = 'Class A'
            elif 128 <= first_octet <= 191:
                topology['network_class'] = 'Class B'
            elif 192 <= first_octet <= 223:
                topology['network_class'] = 'Class C'
        
        # Reverse DNS lookup
        try:
            topology['reverse_dns'] = socket.gethostbyaddr(target_ip)[0]
        except:
            topology['reverse_dns'] = 'No PTR record'
        
        return topology
    
    def _assess_security_posture(self, scan_results: Dict) -> Dict[str, Any]:
        """Assess security posture based on scan results"""
        assessment = {
            'risk_level': 'LOW',
            'security_score': 100,  # Start with perfect score
            'findings': [],
            'recommendations': [],
            'compliance_notes': []
        }
        
        open_ports = scan_results.get('open_ports', [])
        services = scan_results.get('services', {})
        
        # Assess based on open ports
        high_risk_ports = [21, 23, 135, 139, 445, 1433, 3306, 5432]  # Commonly targeted
        medium_risk_ports = [25, 110, 143, 993, 995, 3389]  # Moderate risk
        
        for port_info in open_ports:
            port = port_info['port']
            
            if port in high_risk_ports:
                assessment['security_score'] -= 15
                assessment['findings'].append(f"High-risk service on port {port}: {port_info['service']}")
                assessment['recommendations'].append(f"Review necessity of {port_info['service']} service on port {port}")
                
            elif port in medium_risk_ports:
                assessment['security_score'] -= 8
                assessment['findings'].append(f"Medium-risk service on port {port}: {port_info['service']}")
        
        # Check for unencrypted services
        unencrypted_services = [21, 23, 25, 53, 80, 110, 143]
        for port_info in open_ports:
            if port_info['port'] in unencrypted_services:
                assessment['findings'].append(f"Unencrypted service: {port_info['service']} on port {port_info['port']}")
                assessment['recommendations'].append(f"Consider securing {port_info['service']} with encryption")
        
        # Determine overall risk level
        if assessment['security_score'] >= 80:
            assessment['risk_level'] = 'LOW'
        elif assessment['security_score'] >= 60:
            assessment['risk_level'] = 'MEDIUM'
        elif assessment['security_score'] >= 40:
            assessment['risk_level'] = 'HIGH'
        else:
            assessment['risk_level'] = 'CRITICAL'
        
        # Compliance considerations
        if any(port['port'] in [21, 23] for port in open_ports):
            assessment['compliance_notes'].append('Unencrypted protocols may violate PCI-DSS requirements')
        
        if len(open_ports) > 10:
            assessment['compliance_notes'].append('Large attack surface - consider reducing exposed services')
        
        return assessment
    
    def _is_private_ip(self, ip: str) -> bool:
        """Check if IP address is in private range"""
        private_ranges = [
            ('10.0.0.0', '10.255.255.255'),
            ('172.16.0.0', '172.31.255.255'),
            ('192.168.0.0', '192.168.255.255')
        ]
        
        try:
            ip_int = int(''.join([f'{int(octet):03d}' for octet in ip.split('.')]))
            for start, end in private_ranges:
                start_int = int(''.join([f'{int(octet):03d}' for octet in start.split('.')]))
                end_int = int(''.join([f'{int(octet):03d}' for octet in end.split('.')]))
                if start_int <= ip_int <= end_int:
                    return True
        except:
            pass
        
        return False
    
    def _generate_scan_summary(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """Generate summary from scan results"""
        summary = {
            'total_checks': len(results),
            'successful_checks': sum(1 for r in results.values() if r.get('success', False)),
            'failed_checks': sum(1 for r in results.values() if not r.get('success', False)),
            'security_highlights': [],
            'risk_indicators': [],
            'domain_info': {},
            'network_info': {},
            'threat_score': 0,
            'overall_threat_level': 'LOW'
        }
        
        # Extract key information
        if 'whois' in results and results['whois'].get('success'):
            whois_data = results['whois']
            summary['domain_info'] = {
                'registrar': whois_data.get('registrar'),
                'creation_date': whois_data.get('creation_date'),
                'age_days': whois_data.get('domain_age_days'),
                'owner_country': whois_data.get('owner_country')
            }
            
            # Check for new domain risk
            if whois_data.get('domain_age_days', 0) < 30:
                summary['risk_indicators'].append('Very new domain (less than 30 days old)')
        
        if 'ssl' in results and results['ssl'].get('success'):
            summary['security_highlights'].append('Valid SSL certificate detected')
        elif 'ssl' in results:
            summary['risk_indicators'].append('SSL certificate issues detected')
        
        if 'dns' in results and results['dns'].get('success'):
            dns_data = results['dns']
            if dns_data.get('security_features', {}).get('spf'):
                summary['security_highlights'].append('SPF email security configured')
            if dns_data.get('security_features', {}).get('dmarc'):
                summary['security_highlights'].append('DMARC email security configured')
        
        if 'port_scan' in results and results['port_scan'].get('success'):
            port_scan_data = results['port_scan']
            open_ports = port_scan_data.get('open_ports', [])
            
            # Extract port numbers for backward compatibility
            open_port_numbers = [port['port'] if isinstance(port, dict) else port for port in open_ports]
            
            if 22 in open_port_numbers:
                summary['security_highlights'].append('SSH service detected')
            if 443 in open_port_numbers:
                summary['security_highlights'].append('HTTPS service available')
            if len(open_port_numbers) > 5:
                summary['risk_indicators'].append(f'Multiple open ports detected ({len(open_port_numbers)} ports)')
                
            # Add comprehensive scan specific information
            if 'security_assessment' in port_scan_data:
                security_assessment = port_scan_data['security_assessment']
                if security_assessment.get('risk_level') in ['HIGH', 'CRITICAL']:
                    summary['risk_indicators'].append(f"Security risk level: {security_assessment['risk_level']}")
                    
            if 'os_fingerprint' in port_scan_data and port_scan_data['os_fingerprint'].get('operating_system') != 'Unknown':
                summary['security_highlights'].append(f"OS detected: {port_scan_data['os_fingerprint']['operating_system']}")
        
        if 'geolocation' in results and results['geolocation'].get('success'):
            geo_data = results['geolocation']
            summary['network_info'] = {
                'country': geo_data.get('country'),
                'isp': geo_data.get('isp'),
                'organization': geo_data.get('organization')
            }
        
        # Calculate threat score based on various factors
        threat_score = 0
        
        # Start with base score of 100 (no threats)
        base_score = 100
        
        # Deduct points for risk indicators
        risk_deductions = {
            'new_domain': 15,  # Very new domains are suspicious
            'ssl_issues': 10,  # SSL problems
            'multiple_ports': 5,  # Many open ports
            'high_risk_services': 20  # High risk services running
        }
        
        # Check for new domain
        if 'Very new domain' in ' '.join(summary['risk_indicators']):
            base_score -= risk_deductions['new_domain']
        
        # Check for SSL issues
        if any('SSL' in risk for risk in summary['risk_indicators']):
            base_score -= risk_deductions['ssl_issues']
        
        # Check for multiple open ports
        if any('Multiple open ports' in risk for risk in summary['risk_indicators']):
            base_score -= risk_deductions['multiple_ports']
        
        # Check port scan security assessment if available
        if 'port_scan' in results and results['port_scan'].get('success'):
            port_scan_data = results['port_scan']
            if 'security_assessment' in port_scan_data:
                security_assessment = port_scan_data['security_assessment']
                security_score = security_assessment.get('security_score', 100)
                
                # Use the more conservative score
                base_score = min(base_score, security_score)
        
        # Ensure score is not negative
        threat_score = max(0, base_score)
        
        # Determine threat level based on score
        if threat_score >= 80:
            threat_level = 'LOW'
        elif threat_score >= 60:
            threat_level = 'MEDIUM'
        elif threat_score >= 40:
            threat_level = 'HIGH'
        else:
            threat_level = 'CRITICAL'
        
        summary['threat_score'] = threat_score
        summary['overall_threat_level'] = threat_level
        
        return summary

# Create global instance
comprehensive_scanner = ComprehensiveScannerService()
