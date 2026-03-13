#!/usr/bin/env python3
"""
CyberGuardian Local Database Module
Persistent storage using SQLite for local-first approach
"""

import sqlite3
import json
import uuid
import logging
from datetime import datetime, timezone
from pathlib import Path
import os

logger = logging.getLogger(__name__)

class LocalDatabase:
    def __init__(self, db_path="cyberguardian.db"):
        """Initialize local SQLite database"""
        self.db_path = Path(db_path)
        self.connection = None
        self._ensure_database_exists()
        self._create_tables()
        
    def _ensure_database_exists(self):
        """Ensure database file exists and is accessible"""
        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self.connection = sqlite3.connect(str(self.db_path), check_same_thread=False)
            self.connection.row_factory = sqlite3.Row  # Enable dict-like access
            logger.info(f"Connected to local database: {self.db_path}")
        except Exception as e:
            logger.error(f"Failed to connect to database: {e}")
            raise
    
    def _create_tables(self):
        """Create all required tables"""
        try:
            cursor = self.connection.cursor()
            
            # User profiles table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS user_profiles (
                    id TEXT PRIMARY KEY,
                    email TEXT UNIQUE,
                    password_hash TEXT,
                    full_name TEXT,
                    avatar_url TEXT,
                    role TEXT DEFAULT 'user',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # Threat analyses table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS threat_analyses (
                    id TEXT PRIMARY KEY,
                    user_id TEXT,
                    target TEXT NOT NULL,
                    target_type TEXT NOT NULL CHECK (target_type IN ('url', 'ip', 'domain')),
                    risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
                    risk_level TEXT NOT NULL CHECK (risk_level IN ('minimal', 'low', 'medium', 'high', 'critical')),
                    threats TEXT, -- JSON string
                    recommendations TEXT, -- JSON array
                    analysis_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (user_id) REFERENCES user_profiles (id) ON DELETE CASCADE
                )
            """)
            
            # Phishing detections table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS phishing_detections (
                    id TEXT PRIMARY KEY,
                    user_id TEXT,
                    url TEXT NOT NULL,
                    is_phishing BOOLEAN NOT NULL DEFAULT 0,
                    confidence REAL NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
                    features TEXT, -- JSON string
                    domain_info TEXT, -- JSON string
                    risk_factors TEXT, -- JSON array
                    detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (user_id) REFERENCES user_profiles (id) ON DELETE CASCADE
                )
            """)
            
            # Vulnerability scans table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS vulnerability_scans (
                    id TEXT PRIMARY KEY,
                    scan_id TEXT UNIQUE NOT NULL,
                    user_id TEXT,
                    target_url TEXT NOT NULL,
                    scan_types TEXT NOT NULL, -- JSON array
                    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'completed', 'failed')),
                    results TEXT, -- JSON string
                    total_vulnerabilities INTEGER DEFAULT 0,
                    critical_count INTEGER DEFAULT 0,
                    high_count INTEGER DEFAULT 0,
                    medium_count INTEGER DEFAULT 0,
                    low_count INTEGER DEFAULT 0,
                    started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    completed_at TIMESTAMP,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (user_id) REFERENCES user_profiles (id) ON DELETE CASCADE
                )
            """)
            
            # Security reports table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS security_reports (
                    id TEXT PRIMARY KEY,
                    user_id TEXT,
                    report_type TEXT NOT NULL CHECK (report_type IN ('threat_summary', 'vulnerability_report', 'phishing_analysis', 'comprehensive')),
                    title TEXT NOT NULL,
                    content TEXT NOT NULL, -- JSON string
                    generated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (user_id) REFERENCES user_profiles (id) ON DELETE CASCADE
                )
            """)
            
            # Audit logs table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id TEXT PRIMARY KEY,
                    user_id TEXT,
                    action TEXT NOT NULL,
                    resource_type TEXT NOT NULL,
                    resource_id TEXT,
                    details TEXT, -- JSON string
                    ip_address TEXT,
                    user_agent TEXT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (user_id) REFERENCES user_profiles (id) ON DELETE SET NULL
                )
            """)
            
            # Threat intelligence table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS threat_intelligence (
                    id TEXT PRIMARY KEY,
                    threat_type TEXT NOT NULL,
                    indicator TEXT NOT NULL,
                    description TEXT,
                    severity TEXT CHECK (severity IN ('low', 'medium', 'high', 'critical')),
                    source TEXT,
                    is_active BOOLEAN DEFAULT 1,
                    tags TEXT, -- JSON array
                    metadata TEXT, -- JSON string
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # Create indexes for better performance
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_threat_analyses_user_id ON threat_analyses(user_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_threat_analyses_timestamp ON threat_analyses(analysis_timestamp)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_phishing_detections_user_id ON phishing_detections(user_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_phishing_detections_timestamp ON phishing_detections(detected_at)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_vulnerability_scans_user_id ON vulnerability_scans(user_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_vulnerability_scans_scan_id ON vulnerability_scans(scan_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_security_reports_user_id ON security_reports(user_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_threat_intelligence_active ON threat_intelligence(is_active)")
            
            # Insert sample threat intelligence data
            sample_data = [
                ('domain', 'malicious-example.com', 'Known phishing domain', 'high', 'CyberGuardian Intelligence', '["phishing", "malware"]'),
                ('ip', '192.168.1.100', 'Suspicious IP address', 'medium', 'Internal Analysis', '["suspicious", "scanning"]'),
                ('url', 'http://phishing-site.com/login', 'Fake login page', 'critical', 'User Reports', '["phishing", "credential-theft"]')
            ]
            
            cursor.execute("SELECT COUNT(*) FROM threat_intelligence")
            if cursor.fetchone()[0] == 0:
                for threat_type, indicator, description, severity, source, tags in sample_data:
                    cursor.execute("""
                        INSERT INTO threat_intelligence (id, threat_type, indicator, description, severity, source, tags)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                    """, (str(uuid.uuid4()), threat_type, indicator, description, severity, source, tags))
            
            self.connection.commit()
            logger.info("Local database tables created successfully")
            
        except Exception as e:
            logger.error(f"Failed to create tables: {e}")
            raise
            
    def create_user(self, user_data):
        """Create a new user profile"""
        try:
            cursor = self.connection.cursor()
            user_id = user_data.get('id', str(uuid.uuid4()))
            
            cursor.execute("""
                INSERT INTO user_profiles (id, email, password_hash, full_name, role)
                VALUES (?, ?, ?, ?, ?)
            """, (
                user_id,
                user_data['email'],
                user_data['password_hash'],
                user_data.get('full_name', ''),
                'user'
            ))
            
            self.connection.commit()
            logger.info(f"Created user: {user_data['email']}")
            return {'id': user_id}
            
        except sqlite3.IntegrityError:
            return {'error': 'Email already exists'}
        except Exception as e:
            logger.error(f"Failed to create user: {e}")
            return {'error': str(e)}

    def get_user_by_email(self, email):
        """Get user by email address"""
        try:
            cursor = self.connection.cursor()
            cursor.execute("SELECT * FROM user_profiles WHERE email = ?", (email,))
            row = cursor.fetchone()
            return dict(row) if row else None
        except Exception as e:
            logger.error(f"Failed to get user by email: {e}")
            return None
            
    def get_user_by_id(self, user_id):
        """Get user by ID"""
        try:
            cursor = self.connection.cursor()
            cursor.execute("SELECT * FROM user_profiles WHERE id = ?", (user_id,))
            row = cursor.fetchone()
            return dict(row) if row else None
        except Exception as e:
            logger.error(f"Failed to get user by id: {e}")
            return None
    
    def create_threat_analysis(self, analysis_data):
        """Create a new threat analysis record"""
        try:
            cursor = self.connection.cursor()
            analysis_id = str(uuid.uuid4())
            
            cursor.execute("""
                INSERT INTO threat_analyses (id, user_id, target, target_type, risk_score, risk_level, threats, recommendations)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                analysis_id,
                analysis_data.get('user_id'),
                analysis_data['target'],
                analysis_data['target_type'],
                analysis_data['risk_score'],
                analysis_data['risk_level'],
                json.dumps(analysis_data.get('threats', [])),
                json.dumps(analysis_data.get('recommendations', []))
            ))
            
            self.connection.commit()
            logger.info(f"Created threat analysis: {analysis_id}")
            return {'id': analysis_id}
            
        except Exception as e:
            logger.error(f"Failed to create threat analysis: {e}")
            return {'error': str(e)}
    
    def create_phishing_detection(self, detection_data):
        """Create a new phishing detection record"""
        try:
            cursor = self.connection.cursor()
            detection_id = str(uuid.uuid4())
            
            cursor.execute("""
                INSERT INTO phishing_detections (id, user_id, url, is_phishing, confidence, features, domain_info, risk_factors)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                detection_id,
                detection_data.get('user_id'),
                detection_data['url'],
                detection_data['is_phishing'],
                detection_data['confidence'],
                json.dumps(detection_data.get('features', {})),
                json.dumps(detection_data.get('domain_info', {})),
                json.dumps(detection_data.get('risk_factors', []))
            ))
            
            self.connection.commit()
            logger.info(f"Created phishing detection: {detection_id}")
            return {'id': detection_id}
            
        except Exception as e:
            logger.error(f"Failed to create phishing detection: {e}")
            return {'error': str(e)}
    
    def create_vulnerability_scan(self, scan_data):
        """Create a new vulnerability scan record"""
        try:
            cursor = self.connection.cursor()
            scan_id = scan_data.get('scan_id', str(uuid.uuid4()))
            
            cursor.execute("""
                INSERT INTO vulnerability_scans 
                (id, scan_id, user_id, target_url, scan_types, status, results, total_vulnerabilities, 
                 critical_count, high_count, medium_count, low_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                str(uuid.uuid4()),
                scan_id,
                scan_data.get('user_id'),
                scan_data['target_url'],
                json.dumps(scan_data.get('scan_types', [])),
                scan_data.get('status', 'pending'),
                json.dumps(scan_data.get('results', {})),
                scan_data.get('total_vulnerabilities', 0),
                scan_data.get('critical_count', 0),
                scan_data.get('high_count', 0),
                scan_data.get('medium_count', 0),
                scan_data.get('low_count', 0)
            ))
            
            self.connection.commit()
            logger.info(f"Created vulnerability scan: {scan_id}")
            return {'scan_id': scan_id}
            
        except Exception as e:
            logger.error(f"Failed to create vulnerability scan: {e}")
            return {'error': str(e)}
    
    def create_security_report(self, report_data):
        """Create a new security report record"""
        try:
            cursor = self.connection.cursor()
            report_id = str(uuid.uuid4())
            
            cursor.execute("""
                INSERT INTO security_reports (id, user_id, report_type, title, content)
                VALUES (?, ?, ?, ?, ?)
            """, (
                report_id,
                report_data.get('user_id'),
                report_data['report_type'],
                report_data['title'],
                json.dumps(report_data['content'])
            ))
            
            self.connection.commit()
            logger.info(f"Created security report: {report_id}")
            return {'id': report_id}
            
        except Exception as e:
            logger.error(f"Failed to create security report: {e}")
            return {'error': str(e)}
    
    def get_scan_history(self, user_id=None, limit=50):
        """Get scan history for dashboard"""
        try:
            cursor = self.connection.cursor()
            
            # Combine all scan types
            query = """
                SELECT 'threat' as type, target as url, analysis_timestamp as timestamp, risk_level, 
                       CASE WHEN risk_level IN ('high', 'critical') THEN 1 ELSE 0 END as threat_detected
                FROM threat_analyses 
                WHERE user_id = ? OR user_id IS NULL
                UNION ALL
                SELECT 'phishing' as type, url, detected_at as timestamp, 
                       CASE WHEN is_phishing THEN 'high' ELSE 'low' END as risk_level, is_phishing as threat_detected
                FROM phishing_detections 
                WHERE user_id = ? OR user_id IS NULL
                UNION ALL
                SELECT 'vulnerability' as type, target_url as url, created_at as timestamp, status as risk_level,
                       CASE WHEN total_vulnerabilities > 0 THEN 1 ELSE 0 END as threat_detected
                FROM vulnerability_scans 
                WHERE user_id = ? OR user_id IS NULL
                ORDER BY timestamp DESC LIMIT ?
            """
            
            cursor.execute(query, (user_id, user_id, user_id, limit))
            results = cursor.fetchall()
            
            return [dict(row) for row in results]
            
        except Exception as e:
            logger.error(f"Failed to get scan history: {e}")
            return []
    
    def get_statistics(self, user_id=None):
        """Get dashboard statistics"""
        try:
            cursor = self.connection.cursor()
            
            # Total scans
            cursor.execute("""
                SELECT 
                    (SELECT COUNT(*) FROM threat_analyses WHERE user_id = ? OR user_id IS NULL) +
                    (SELECT COUNT(*) FROM phishing_detections WHERE user_id = ? OR user_id IS NULL) +
                    (SELECT COUNT(*) FROM vulnerability_scans WHERE user_id = ? OR user_id IS NULL) as total_scans
            """, (user_id, user_id, user_id))
            total_scans = cursor.fetchone()[0]
            
            # Threats detected
            cursor.execute("""
                SELECT COUNT(*) FROM threat_analyses 
                WHERE (user_id = ? OR user_id IS NULL) AND risk_level IN ('high', 'critical')
            """, (user_id,))
            threats_detected = cursor.fetchone()[0]
            
            # Phishing attempts
            cursor.execute("""
                SELECT COUNT(*) FROM phishing_detections 
                WHERE (user_id = ? OR user_id IS NULL) AND is_phishing = 1
            """, (user_id,))
            phishing_attempts = cursor.fetchone()[0]
            
            # Vulnerabilities
            cursor.execute("""
                SELECT COALESCE(SUM(total_vulnerabilities), 0) FROM vulnerability_scans 
                WHERE user_id = ? OR user_id IS NULL
            """, (user_id,))
            vulnerabilities = cursor.fetchone()[0]
            
            # Recent activity (last 24 hours)
            cursor.execute("""
                SELECT COUNT(*) FROM (
                    SELECT analysis_timestamp as ts FROM threat_analyses WHERE user_id = ? OR user_id IS NULL
                    UNION ALL
                    SELECT detected_at as ts FROM phishing_detections WHERE user_id = ? OR user_id IS NULL
                    UNION ALL
                    SELECT created_at as ts FROM vulnerability_scans WHERE user_id = ? OR user_id IS NULL
                ) WHERE ts >= datetime('now', '-1 day')
            """, (user_id, user_id, user_id))
            recent_scans = cursor.fetchone()[0]
            
            return {
                'total_scans': total_scans,
                'threats_detected': threats_detected,
                'phishing_attempts': phishing_attempts,
                'vulnerabilities': vulnerabilities,
                'scans_24h': recent_scans,
                'active_scans': 0  # No active scans in local mode
            }
            
        except Exception as e:
            logger.error(f"Failed to get statistics: {e}")
            return {
                'total_scans': 0,
                'threats_detected': 0,
                'phishing_attempts': 0,
                'vulnerabilities': 0,
                'scans_24h': 0,
                'active_scans': 0
            }
    
    def close(self):
        """Close database connection"""
        if self.connection:
            self.connection.close()
            logger.info("Database connection closed")

# Global database instance
_local_db = None

def get_local_db():
    """Get or create local database instance"""
    global _local_db
    if _local_db is None:
        # Use a more reliable path for the database file
        # Check if we're in a specific environment or use the current directory
        base_dir = os.path.dirname(os.path.abspath(__file__))
        data_dir = os.path.join(base_dir, 'data')
        
        # Ensure data directory exists
        if not os.path.exists(data_dir):
            os.makedirs(data_dir, exist_ok=True)
            
        db_path = os.path.join(data_dir, 'cyberguardian.db')
        _local_db = LocalDatabase(db_path)
    return _local_db

def close_local_db():
    """Close local database connection"""
    global _local_db
    if _local_db:
        _local_db.close()
        _local_db = None