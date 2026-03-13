#!/usr/bin/env python3
"""
Security Scan History Manager
Manages scan history storage
"""

import sqlite3
import json
import hashlib
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional
import logging
import os

logger = logging.getLogger(__name__)

class ScanHistoryManager:
    """
    Manages comprehensive scan history
    """
    
    def __init__(self, db_path: str = "scan_history.db"):
        self.db_path = db_path
        self.init_database()
    
    def init_database(self):
        """Initialize the scan history database"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Create scan_history table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS scan_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT UNIQUE NOT NULL,
                    target_url TEXT NOT NULL,
                    target_domain TEXT,
                    target_ip TEXT,
                    scan_type TEXT NOT NULL,
                    scan_timestamp TIMESTAMP NOT NULL,
                    user_id TEXT,
                    scan_duration REAL,
                    status TEXT DEFAULT 'completed',
                    full_results TEXT,  -- JSON blob of complete results
                    summary_results TEXT,  -- JSON blob of limited results for users
                    risk_level TEXT,
                    security_score INTEGER,
                    open_ports_count INTEGER DEFAULT 0,
                    findings_count INTEGER DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Create indexes for better performance
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_scan_timestamp ON scan_history(scan_timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_user_id ON scan_history(user_id)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_target_domain ON scan_history(target_domain)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_risk_level ON scan_history(risk_level)')
            
            conn.commit()
            conn.close()
            
            logger.info("Scan history database initialized successfully")
            
        except Exception as e:
            logger.error(f"Error initializing database: {e}")
            raise
    
    def store_scan_result(self, scan_data: Dict[str, Any], user_id: str = None) -> str:
        """
        Store scan result in the database
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            scan_id = scan_data.get('scan_id', self._generate_scan_id())
            target_url = scan_data.get('target_url', '')
            target_domain = scan_data.get('target_domain', '')
            target_ip = scan_data.get('target_ip', '')
            scan_type = scan_data.get('scan_type', 'comprehensive')
            scan_timestamp = scan_data.get('scan_timestamp', datetime.now().isoformat())
            scan_duration = scan_data.get('scan_duration', 0)
            
            # Extract key metrics
            risk_level = self._extract_risk_level(scan_data)
            security_score = self._extract_security_score(scan_data)
            open_ports_count = self._extract_open_ports_count(scan_data)
            findings_count = self._extract_findings_count(scan_data)
            
            # Store full results
            full_results = json.dumps(scan_data)
            
            # Create summary
            summary_results = json.dumps(self._create_user_summary(scan_data))
            
            cursor.execute('''
                INSERT OR REPLACE INTO scan_history 
                (scan_id, target_url, target_domain, target_ip, scan_type, scan_timestamp, 
                 user_id, scan_duration, full_results, summary_results, 
                 risk_level, security_score, open_ports_count, findings_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (scan_id, target_url, target_domain, target_ip, scan_type, scan_timestamp,
                  user_id, scan_duration, full_results, summary_results,
                  risk_level, security_score, open_ports_count, findings_count))
            
            conn.commit()
            conn.close()
            
            logger.info(f"Scan result stored: {scan_id}")
            return scan_id
            
        except Exception as e:
            logger.error(f"Error storing scan result: {e}")
            raise
    
    def get_scan_history(self, user_id: str = None, 
                        limit: int = 50, offset: int = 0, 
                        filters: Dict[str, Any] = None) -> List[Dict[str, Any]]:
        """
        Get scan history
        """
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            base_query = '''
                SELECT id, scan_id, target_url, target_domain, target_ip, scan_type,
                       scan_timestamp, scan_duration, status, full_results,
                       risk_level, security_score, open_ports_count, findings_count, created_at
                FROM scan_history
            '''
            where_conditions = []
            params = []
            
            if user_id:
                where_conditions.append('user_id = ?')
                params.append(user_id)
            
            if filters:
                if filters.get('target_domain'):
                    where_conditions.append('target_domain LIKE ?')
                    params.append(f"%{filters['target_domain']}%")
                
                if filters.get('risk_level'):
                    where_conditions.append('risk_level = ?')
                    params.append(filters['risk_level'])
            
            if where_conditions:
                query = base_query + ' WHERE ' + ' AND '.join(where_conditions)
            else:
                query = base_query
            
            query += ' ORDER BY scan_timestamp DESC LIMIT ? OFFSET ?'
            params.extend([limit, offset])
            
            cursor.execute(query, params)
            rows = cursor.fetchall()
            
            results = []
            for row in rows:
                record = dict(row)
                if record.get('full_results'):
                    try:
                        record['scan_results'] = json.loads(record['full_results'])
                        del record['full_results']
                    except:
                        record['scan_results'] = {}
                results.append(record)
            
            conn.close()
            return results
        except Exception as e:
            logger.error(f"Error retrieving scan history: {e}")
            return []
    
    def get_scan_by_id(self, scan_id: str, user_id: str = None) -> Dict[str, Any]:
        """
        Get specific scan by ID
        """
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            query = 'SELECT * FROM scan_history WHERE scan_id = ?'
            params = [scan_id]
            
            if user_id:
                query += ' AND user_id = ?'
                params.append(user_id)
            
            cursor.execute(query, params)
            row = cursor.fetchone()
            conn.close()
            
            if row:
                record = dict(row)
                if record.get('full_results'):
                    try:
                        record['scan_results'] = json.loads(record['full_results'])
                        del record['full_results']
                    except:
                        record['scan_results'] = {}
                return record
            return None
        except Exception as e:
            logger.error(f"Error retrieving scan by ID: {e}")
            return None

    def _generate_scan_id(self) -> str:
        """Generate unique scan ID"""
        timestamp = datetime.now().isoformat()
        hash_input = f"{timestamp}_{os.urandom(8).hex()}"
        return hashlib.md5(hash_input.encode()).hexdigest()[:16]
    
    def _create_user_summary(self, scan_data: Dict[str, Any]) -> Dict[str, Any]:
        """Create user-friendly summary for quick viewing"""
        summary = scan_data.get('summary', {})
        
        limited_results = {
            'scan_id': scan_data.get('scan_id'),
            'target_domain': scan_data.get('target_domain'),
            'scan_timestamp': scan_data.get('scan_timestamp'),
            'scan_duration': scan_data.get('scan_duration'),
            'summary': {
                'total_checks': summary.get('total_checks', 0),
                'successful_checks': summary.get('successful_checks', 0),
                'security_highlights': summary.get('security_highlights', [])[:3],
                'risk_indicators': summary.get('risk_indicators', [])[:3],
                'domain_info': {
                    'age_days': summary.get('domain_info', {}).get('age_days'),
                    'registrar': summary.get('domain_info', {}).get('registrar')
                },
                'network_info': {
                    'country': summary.get('network_info', {}).get('country'),
                    'isp': summary.get('network_info', {}).get('isp')
                }
            }
        }
        
        return limited_results
    
    def _extract_risk_level(self, scan_data: Dict[str, Any]) -> str:
        """Extract risk level from scan data"""
        summary = scan_data.get('summary', {})
        risk_indicators = summary.get('risk_indicators', [])
        
        results = scan_data.get('results', {})
        if 'port_scan' in results and 'security_assessment' in results['port_scan']:
            return results['port_scan']['security_assessment'].get('risk_level', 'UNKNOWN')
        
        if len(risk_indicators) > 5:
            return 'HIGH'
        elif len(risk_indicators) > 2:
            return 'MEDIUM'
        else:
            return 'LOW'
    
    def _extract_security_score(self, scan_data: Dict[str, Any]) -> int:
        """Extract security score from scan data"""
        results = scan_data.get('results', {})
        if 'port_scan' in results and 'security_assessment' in results['port_scan']:
            return results['port_scan']['security_assessment'].get('security_score', 0)
        return 0
    
    def _extract_open_ports_count(self, scan_data: Dict[str, Any]) -> int:
        """Extract open ports count from scan data"""
        results = scan_data.get('results', {})
        if 'port_scan' in results:
            return len(results['port_scan'].get('open_ports', []))
        return 0
    
    def _extract_findings_count(self, scan_data: Dict[str, Any]) -> int:
        """Extract findings count from scan data"""
        results = scan_data.get('results', {})
        if 'port_scan' in results and 'security_assessment' in results['port_scan']:
            findings = results['port_scan']['security_assessment'].get('findings', [])
            return len(findings)
        
        summary = scan_data.get('summary', {})
        return len(summary.get('risk_indicators', []))

# Create global instance
scan_history_manager = ScanHistoryManager()
