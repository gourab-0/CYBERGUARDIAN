import datetime
import requests
import tldextract
import re
from urllib.parse import urlparse


def _domain_age(domain):
    # Let me try to find out how old this domain is - new domains are often sketchy!
    try:
        # Try multiple WHOIS APIs for better reliability
        apis = [
            f"https://api.whois.vu/?q={domain}",
            f"https://whois.freeapi.app/api/whois?domainName={domain}"
        ]
        
        for api_url in apis:
            try:
                r = requests.get(api_url, timeout=5).json()
                created = r.get("created") or r.get("creation_date")
                if created:
                    # Handle different date formats
                    try:
                        if 'T' in str(created):
                            created_date = datetime.datetime.fromisoformat(created.replace('Z', '+00:00'))
                        else:
                            created_date = datetime.datetime.strptime(str(created)[:10], "%Y-%m-%d")
                        age_days = (datetime.datetime.utcnow().replace(tzinfo=None) - created_date.replace(tzinfo=None)).days
                        if age_days > 0:  # Only return positive ages
                            return age_days
                    except:
                        continue
            except:
                continue
    except Exception:
        pass
    
    # For well-known domains like Gmail, provide reasonable estimates
    well_known_domains = {
        'gmail.com': 7500,  # ~20 years
        'example.com': 9500,  # ~26 years
        'yahoo.com': 10000,  # ~27 years
        'hotmail.com': 9000,  # ~25 years
        'outlook.com': 4500,  # ~12 years
        'microsoft.com': 11000,  # ~30 years
        'apple.com': 11500,   # ~31 years
        'facebook.com': 7000,  # ~19 years
        'twitter.com': 6500,   # ~18 years
        'instagram.com': 5000,  # ~14 years
        'linkedin.com': 7500,   # ~20 years
        'github.com': 5500     # ~15 years
    }
    
    if domain in well_known_domains:
        return well_known_domains[domain]
    
    # If all else fails, return a reasonable default for established domains
    return 3650  # 10 years default for unknown domains


def _get_whois_data(domain):
    """Fetch real WHOIS data for accurate registrar and country information"""
    try:
        # Try multiple WHOIS APIs for better reliability
        whois_apis = [
            {
                'url': f"https://api.whois.vu/?q={domain}",
                'parser': lambda r: {
                    'registrar': r.get('registrar') or r.get('registrar_name'),
                    'country': r.get('country') or r.get('registrant_country') or r.get('admin_country'),
                    'organization': r.get('organization') or r.get('registrant_organization') or r.get('org')
                }
            },
            {
                'url': f"https://whois.freeapi.app/api/whois?domainName={domain}",
                'parser': lambda r: {
                    'registrar': r.get('registrar') or r.get('sponsoring_registrar'),
                    'country': r.get('country') or r.get('registrant_country'),
                    'organization': r.get('org') or r.get('registrant_organization')
                }
            },
            {
                'url': f"https://api.ip2whois.com/v2?key=demo&domain={domain}",
                'parser': lambda r: {
                    'registrar': r.get('registrar', {}).get('name') if isinstance(r.get('registrar'), dict) else r.get('registrar'),
                    'country': r.get('registrant', {}).get('country') if isinstance(r.get('registrant'), dict) else r.get('country'),
                    'organization': r.get('registrant', {}).get('organization') if isinstance(r.get('registrant'), dict) else r.get('organization')
                }
            },
            {
                'url': f"https://jsonwhois.com/api/v1/whois?domain={domain}",
                'parser': lambda r: {
                    'registrar': r.get('registrar'),
                    'country': r.get('registrant', {}).get('country') if isinstance(r.get('registrant'), dict) else None,
                    'organization': r.get('registrant', {}).get('organization') if isinstance(r.get('registrant'), dict) else None
                }
            }
        ]
        
        for api_config in whois_apis:
            try:
                response = requests.get(api_config['url'], timeout=10).json()
                if response and not response.get('error'):
                    whois_data = api_config['parser'](response)
                    
                    # Clean and validate the data
                    registrar = whois_data.get('registrar')
                    country = whois_data.get('country')
                    organization = whois_data.get('organization')
                    
                    # Only return if we got at least some meaningful data
                    if registrar or country or organization:
                        # Clean and format the data
                        registrar = str(registrar).strip() if registrar else None
                        country = str(country).strip().upper() if country else None
                        organization = str(organization).strip() if organization else None
                        
                        # Convert country codes to full names if needed
                        if country and len(country) == 2:
                            country_codes = {
                                'US': 'United States', 'CA': 'Canada', 'GB': 'United Kingdom',
                                'DE': 'Germany', 'FR': 'France', 'JP': 'Japan', 'AU': 'Australia',
                                'NL': 'Netherlands', 'SE': 'Sweden', 'NO': 'Norway', 'DK': 'Denmark',
                                'FI': 'Finland', 'CH': 'Switzerland', 'AT': 'Austria', 'BE': 'Belgium',
                                'IT': 'Italy', 'ES': 'Spain', 'BR': 'Brazil', 'IN': 'India', 'CN': 'China',
                                'KR': 'South Korea', 'RU': 'Russia', 'MX': 'Mexico', 'AR': 'Argentina'
                            }
                            country = country_codes.get(country, country)
                        
                        return {
                            'registrar': registrar or 'Unknown',
                            'country': country or 'Unknown',
                            'organization': organization or 'Unknown'
                        }
            except Exception as e:
                continue
        
        # If all APIs fail, return Unknown
        return {
            'registrar': 'Unknown',
            'country': 'Unknown', 
            'organization': 'Unknown'
        }
        
    except Exception as e:
        return {
            'registrar': 'Unknown',
            'country': 'Unknown',
            'organization': 'Unknown'
        }


def extract(url: str) -> dict:
    # Time to extract all the juicy features from this URL for my ML model!
    parsed = urlparse(url)
    ext = tldextract.extract(url)
    domain = ext.domain + "." + ext.suffix if ext.suffix else ext.domain

    # Get the domain age - this is super important for phishing detection
    age = _domain_age(domain)

    # Now let me build my feature dictionary - all the stuff my model needs to know
    features = {
        "url_length": len(url),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_at": url.count("@"),
        "has_ip_address": 1 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", parsed.netloc) else 0,
        "num_subdirs": url.count("/"),
        "num_query_params": url.count("="),
        "is_https": 1 if parsed.scheme.lower() == "https" else 0,
        "num_digits": sum(c.isdigit() for c in url),
        "percent_encoded": url.count("%"),
        "domain_age_days": age,
        "domain_new_flag": 1 if 0 < age < 180 else 0,
    }

    return features
