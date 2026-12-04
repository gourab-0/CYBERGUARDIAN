#!/usr/bin/env python3
"""Load and query the bundled PhishTank blacklist URL entries."""

import pandas as pd
import csv
from datetime import datetime, timezone
import json
import sqlite3
from urllib.parse import urlparse
import hashlib
from typing import Dict, List, Optional, Set, Tuple
import logging
import re
from pathlib import Path

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class PhishTankAnalyzer:
    """
    PhishTank blacklist lookup for CyberGuardian.
    """
    
    def __init__(self, csv_path: str = None):
        if csv_path is None:
            current_dir = Path(__file__).resolve().parent
            csv_path = str(current_dir / "phishtank_verified_urls_blacklist.json")
        
        self.csv_path = csv_path
        source_path = Path(csv_path)
        self.db_path = str(source_path.with_name(f"{source_path.stem}_database.sqlite"))
        self.data = None
        self.url_blacklist = set()
        self.domain_blacklist = set()
        self.target_patterns = {}
        self.threat_stats = {}
        
        # Load and process data
        self.load_data()
        self.create_database()
        self.build_blacklists()
        self.analyze_threats()
    
    def load_data(self) -> bool:
        """Load blacklist URLs from the bundled JSON or a compatible CSV."""
        try:
            logger.info(f"Loading PhishTank data from {self.csv_path}")

            if Path(self.csv_path).suffix.lower() == '.json':
                urls = self._load_json_urls(Path(self.csv_path))
                self.data = pd.DataFrame({'url': urls})
            else:
                self.data = pd.read_csv(self.csv_path, encoding='utf-8', low_memory=False)
            
            logger.info(f"Loaded {len(self.data)} blacklist URL entries")
            logger.info(f"📊 Data columns: {list(self.data.columns)}")
            
            return True
            
        except Exception as e:
            logger.error(f"❌ Failed to load PhishTank data: {e}")
            return False

    @staticmethod
    def _load_json_urls(path: Path) -> List[str]:
        """Read the JSON urls array even when later metadata is truncated."""
        text = path.read_text(encoding='utf-8')
        try:
            document = json.loads(text)
        except json.JSONDecodeError:
            document = None

        if isinstance(document, dict):
            urls = document.get('urls')
            if not isinstance(urls, list):
                raise ValueError("JSON blacklist must contain a 'urls' array")
        else:
            match = re.search(r'"urls"\s*:\s*\[', text)
            if not match:
                raise ValueError("JSON blacklist does not contain a 'urls' array")

            decoder = json.JSONDecoder()
            position = match.end()
            urls = []
            first = True
            while True:
                while position < len(text) and text[position].isspace():
                    position += 1
                if position < len(text) and text[position] == ']':
                    break
                if not first:
                    if position >= len(text) or text[position] != ',':
                        raise ValueError("Malformed value in JSON blacklist urls array")
                    position += 1
                    while position < len(text) and text[position].isspace():
                        position += 1
                try:
                    value, position = decoder.raw_decode(text, position)
                except json.JSONDecodeError as error:
                    raise ValueError("Malformed value in JSON blacklist urls array") from error
                if not isinstance(value, str):
                    raise ValueError("JSON blacklist urls must be strings")
                urls.append(value)
                first = False

        if any(not isinstance(url, str) for url in urls):
            raise ValueError("JSON blacklist urls must be strings")
        return [url for url in urls if url.strip()]
    
    def create_database(self) -> bool:
        """Create SQLite database for fast lookups"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Create phishing URLs table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS phishing_urls (
                    phish_id INTEGER PRIMARY KEY,
                    url TEXT UNIQUE NOT NULL,
                    domain TEXT NOT NULL,
                    url_hash TEXT NOT NULL,
                    target TEXT,
                    submission_time TEXT,
                    verification_time TEXT,
                    online TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Create index for fast lookups
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_url_hash ON phishing_urls(url_hash)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_domain ON phishing_urls(domain)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_target ON phishing_urls(target)')
            
            # Insert data
            logger.info("📊 Inserting data into SQLite database...")
            
            for _, row in self.data.iterrows():
                try:
                    url = str(row['url'])
                    domain = urlparse(url).netloc
                    url_hash = hashlib.sha256(url.encode()).hexdigest()
                    
                    cursor.execute('''
                        INSERT OR IGNORE INTO phishing_urls 
                        (phish_id, url, domain, url_hash, target, submission_time, verification_time, online)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ''', (
                        row.get('phish_id'),
                        url,
                        domain,
                        url_hash,
                        row.get('target'),
                        row.get('submission_time'),
                        row.get('verification_time'),
                        row.get('online')
                    ))
                except Exception as e:
                    logger.warning(f"⚠️ Error inserting row: {e}")
                    continue
            
            conn.commit()
            conn.close()
            
            logger.info("✅ SQLite database created successfully")
            return True
            
        except Exception as e:
            logger.error(f"❌ Database creation failed: {e}")
            return False
    
    def build_blacklists(self) -> None:
        """Build URL and domain blacklists for fast checking"""
        try:
            logger.info("🛡️ Building threat blacklists...")
            
            for _, row in self.data.iterrows():
                try:
                    url = str(row['url']).lower().strip()
                    domain = urlparse(url).netloc.lower().strip()
                    
                    if url and url.startswith(('http://', 'https://')):
                        self.url_blacklist.add(url)
                        
                    if domain:
                        self.domain_blacklist.add(domain)
                        
                except Exception:
                    continue
            
            logger.info(f"✅ Built blacklists: {len(self.url_blacklist)} URLs, {len(self.domain_blacklist)} domains")
            
        except Exception as e:
            logger.error(f"❌ Blacklist creation failed: {e}")
    
    def analyze_threats(self) -> None:
        """Analyze threat patterns and statistics"""
        try:
            logger.info("📈 Analyzing threat patterns...")
            
            # Analyze by target
            target_counts = (
                self.data['target'].dropna().value_counts()
                if 'target' in self.data.columns else pd.Series(dtype='int64')
            )
            self.target_patterns = target_counts.to_dict()
            
            # Analyze by domain TLD
            domains = []
            for _, row in self.data.iterrows():
                try:
                    domain = urlparse(str(row['url'])).netloc
                    if '.' in domain:
                        tld = domain.split('.')[-1]
                        domains.append(tld)
                except:
                    continue
            
            tld_series = pd.Series(domains)
            tld_counts = tld_series.value_counts().head(20)
            
            # Generate threat statistics
            self.threat_stats = {
                'total_urls': len(self.data),
                'unique_domains': len(self.domain_blacklist),
                'top_targets': dict(target_counts.head(10)),
                'top_tlds': dict(tld_counts.head(10))
            }
            if 'submission_time' in self.data.columns:
                self.threat_stats['most_recent'] = self.data['submission_time'].max()
                self.threat_stats['oldest'] = self.data['submission_time'].min()
            if 'online' in self.data.columns:
                self.threat_stats['all_online'] = len(self.data[self.data['online'] == 'yes'])
            if 'verified' in self.data.columns:
                self.threat_stats['all_verified'] = len(self.data[self.data['verified'] == 'yes'])
            
            logger.info("✅ Threat analysis completed")
            
        except Exception as e:
            logger.error(f"❌ Threat analysis failed: {e}")
    
    def is_url_malicious(self, url: str) -> Dict[str, any]:
        """Check if a URL is in the phishing blacklist"""
        try:
            url_clean = url.lower().strip()
            domain = urlparse(url).netloc.lower().strip()
            
            # Direct URL match
            url_match = url_clean in self.url_blacklist
            
            # Domain match
            domain_match = domain in self.domain_blacklist
            
            # Get additional info if found
            threat_info = {}
            if url_match or domain_match:
                try:
                    # Query database for details
                    conn = sqlite3.connect(self.db_path)
                    cursor = conn.cursor()
                    
                    if url_match:
                        cursor.execute('SELECT * FROM phishing_urls WHERE url = ? LIMIT 1', (url,))
                    else:
                        cursor.execute('SELECT * FROM phishing_urls WHERE domain = ? LIMIT 1', (domain,))
                    
                    result = cursor.fetchone()
                    if result:
                        columns = [desc[0] for desc in cursor.description]
                        threat_info = dict(zip(columns, result))
                    
                    conn.close()
                except Exception:
                    pass
            
            return {
                'is_malicious': url_match or domain_match,
                'url_match': url_match,
                'domain_match': domain_match,
                'threat_level': 'HIGH' if url_match or domain_match else 'LOW',
                'source': 'PhishTank',
                'details': threat_info,
                'success': True
            }
            
        except Exception as e:
            logger.error(f"❌ URL check failed: {e}")
            return {
                'is_malicious': False,
                'threat_level': 'LOW',
                'success': False,
                'error': str(e)
            }
    
    def search_similar_domains(self, domain: str, limit: int = 10) -> List[str]:
        """Find similar domains in the blacklist"""
        try:
            domain = domain.lower().strip()
            similar_domains = []
            
            for blacklisted_domain in self.domain_blacklist:
                # Simple similarity check (contains, starts with, etc.)
                if (domain in blacklisted_domain or 
                    blacklisted_domain in domain or 
                    any(part in blacklisted_domain for part in domain.split('.') if len(part) > 2)):
                    similar_domains.append(blacklisted_domain)
                    
                if len(similar_domains) >= limit:
                    break
            
            return similar_domains
            
        except Exception as e:
            logger.error(f"❌ Similar domain search failed: {e}")
            return []
    
    def get_target_threats(self, target: str) -> List[Dict]:
        """Get all threats targeting a specific service/brand"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT url, domain, submission_time, verification_time 
                FROM phishing_urls 
                WHERE target LIKE ? 
                ORDER BY submission_time DESC 
                LIMIT 100
            ''', (f'%{target}%',))
            
            results = []
            for row in cursor.fetchall():
                results.append({
                    'url': row[0],
                    'domain': row[1],
                    'submission_time': row[2],
                    'verification_time': row[3]
                })
            
            conn.close()
            return results
            
        except Exception as e:
            logger.error(f"❌ Target threats search failed: {e}")
            return []
    
    def get_threat_stats(self) -> Dict:
        """Get comprehensive threat statistics"""
        return self.threat_stats
    
    def export_blacklist(self, format: str = 'json', output_path: str = None) -> bool:
        """Export blacklist in various formats"""
        try:
            if output_path is None:
                source_path = Path(self.csv_path)
                output_path = str(source_path.with_name(f"{source_path.stem}_export.{format}"))
            
            blacklist_data = {
                'urls': list(self.url_blacklist),
                'domains': list(self.domain_blacklist),
                'stats': self.threat_stats,
                'export_time': datetime.now(timezone.utc).isoformat()
            }
            
            if format.lower() == 'json':
                with open(output_path, 'w', encoding='utf-8') as f:
                    json.dump(blacklist_data, f, indent=2, ensure_ascii=False)
                    
            elif format.lower() == 'txt':
                with open(output_path, 'w', encoding='utf-8') as f:
                    f.write("# CyberGuardian PhishTank URL Blacklist\n")
                    f.write("# URLs:\n")
                    for url in sorted(self.url_blacklist):
                        f.write(f"{url}\n")
                    f.write("\n# Domains:\n")
                    for domain in sorted(self.domain_blacklist):
                        f.write(f"{domain}\n")
            
            logger.info(f"✅ Blacklist exported to {output_path}")
            return True
            
        except Exception as e:
            logger.error(f"❌ Export failed: {e}")
            return False
    
    def integrate_with_cyberguardian(self, api_client) -> Dict:
        """Integrate PhishTank data with CyberGuardian API client"""
        try:
            logger.info("🔗 Integrating PhishTank data with CyberGuardian...")
            
            # Add custom method to API client for PhishTank checking
            def phishtank_blacklist_check(url: str) -> Dict[str, any]:
                """Custom PhishTank blacklist check method"""
                return self.is_url_malicious(url)
            
            # Monkey patch the method to API client
            api_client.phishtank_blacklist_check = phishtank_blacklist_check
            
            integration_stats = {
                'blacklist_urls': len(self.url_blacklist),
                'blacklist_domains': len(self.domain_blacklist),
                'threat_patterns': len(self.target_patterns),
                'integration_time': datetime.now(timezone.utc).isoformat(),
                'status': 'success'
            }
            
            logger.info("✅ PhishTank integration completed successfully!")
            return integration_stats
            
        except Exception as e:
            logger.error(f"❌ Integration failed: {e}")
            return {'status': 'failed', 'error': str(e)}

# Utility functions for integration
def load_phishtank_analyzer() -> PhishTankAnalyzer:
    """Load PhishTank analyzer with default settings"""
    return PhishTankAnalyzer()

def quick_url_check(url: str) -> bool:
    """Quick utility function to check if URL is malicious"""
    try:
        analyzer = PhishTankAnalyzer()
        result = analyzer.is_url_malicious(url)
        return result.get('is_malicious', False)
    except:
        return False

# Example usage and testing
if __name__ == "__main__":
    print("🛡️ CyberGuardian PhishTank Threat Intelligence Analyzer")
    print("=" * 70)
    
    try:
        # Initialize analyzer
        analyzer = PhishTankAnalyzer()
        
        # Display statistics
        stats = analyzer.get_threat_stats()
        print("\n📊 THREAT INTELLIGENCE STATISTICS:")
        print(f"   Blacklist URL entries: {stats['total_urls']:,}")
        print(f"   Unique Domains: {stats['unique_domains']:,}")
        print(f"   All Online: {stats.get('all_online', 'not provided by the bundled data')}")
        print(f"   All Verified: {stats.get('all_verified', 'not provided by the bundled data')}")
        
        print(f"\n🎯 TOP TARGETED BRANDS:")
        for target, count in list(stats['top_targets'].items())[:5]:
            print(f"   {target}: {count:,} threats")
        
        print(f"\n🌐 TOP MALICIOUS TLDs:")
        for tld, count in list(stats['top_tlds'].items())[:5]:
            print(f"   .{tld}: {count:,} domains")
        
        # Test URL checking
        print(f"\n🔍 TESTING URL CHECKS:")
        test_urls = [
            "https://example.com",  # Safe
            "http://allegrolokalnie.pl-oferta1025411.cfd",  # Should be malicious
            "https://example.com"   # Safe
        ]
        
        for test_url in test_urls:
            result = analyzer.is_url_malicious(test_url)
            status = "🔴 MALICIOUS" if result['is_malicious'] else "🟢 SAFE"
            print(f"   {status}: {test_url}")
        
        # Export blacklist
        print(f"\n💾 EXPORTING BLACKLIST:")
        if analyzer.export_blacklist('json'):
            print("   ✅ JSON blacklist exported")
        
        print(f"\n✅ PhishTank integration ready for CyberGuardian!")
        
    except Exception as e:
        print(f"\n❌ Error: {e}")
        print("📝 Note: Ensure the bundled phishtank_verified_urls_blacklist.json file exists")
