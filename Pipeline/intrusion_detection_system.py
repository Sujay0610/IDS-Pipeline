#!/usr/bin/env python3
"""
Intrusion Detection and Logging System
Processes ML predictions and generates security alerts with comprehensive logging
Provides real-time threat detection, alerting, and incident response capabilities
"""

import os
import sys
import json
import time
import logging
import threading
import queue
import sqlite3
import smtplib
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional, Callable, Tuple
from dataclasses import dataclass, asdict
from pathlib import Path
from email.mime.text import MimeText
from email.mime.multipart import MimeMultipart
from collections import defaultdict, deque
import csv
import hashlib

try:
    import pandas as pd
    import numpy as np
except ImportError:
    print("Pandas/NumPy not installed. Install with: pip install pandas numpy")
    sys.exit(1)

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("Intrusion_Detection")

@dataclass
class SecurityAlert:
    """
    Security alert data structure
    """
    alert_id: str
    timestamp: str
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    attack_type: str
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str
    confidence: float
    risk_score: float
    flow_id: str
    description: str
    mitigation_actions: List[str]
    raw_features: Dict[str, Any]
    ml_prediction: Dict[str, Any]
    anomaly_indicators: List[str]
    status: str = "ACTIVE"  # ACTIVE, ACKNOWLEDGED, RESOLVED, FALSE_POSITIVE
    
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'SecurityAlert':
        return cls(**data)

@dataclass
class IncidentReport:
    """
    Security incident report
    """
    incident_id: str
    start_time: str
    end_time: Optional[str]
    severity: str
    attack_type: str
    source_ips: List[str]
    target_ips: List[str]
    alert_count: int
    total_flows: int
    duration_minutes: float
    status: str
    description: str
    timeline: List[Dict[str, Any]]
    impact_assessment: Dict[str, Any]
    response_actions: List[str]

class ThreatIntelligence:
    """
    Threat intelligence and reputation management
    """
    
    def __init__(self):
        self.malicious_ips = set()
        self.suspicious_ips = defaultdict(int)
        self.known_attack_patterns = {}
        self.reputation_scores = defaultdict(float)
        
        # Load threat intelligence data
        self._load_threat_data()
    
    def _load_threat_data(self):
        """
        Load threat intelligence data from files
        """
        try:
            # Load known malicious IPs (placeholder)
            malicious_ips_file = "./threat_intel/malicious_ips.txt"
            if os.path.exists(malicious_ips_file):
                with open(malicious_ips_file, 'r') as f:
                    for line in f:
                        ip = line.strip()
                        if ip and not ip.startswith('#'):
                            self.malicious_ips.add(ip)
                logger.info(f"Loaded {len(self.malicious_ips)} malicious IPs")
        except Exception as e:
            logger.error(f"Error loading threat intelligence: {e}")
    
    def is_malicious_ip(self, ip: str) -> bool:
        """
        Check if IP is known to be malicious
        """
        return ip in self.malicious_ips
    
    def get_reputation_score(self, ip: str) -> float:
        """
        Get reputation score for IP (0.0 = good, 1.0 = bad)
        """
        if ip in self.malicious_ips:
            return 1.0
        
        # Calculate based on suspicious activity
        suspicious_count = self.suspicious_ips.get(ip, 0)
        if suspicious_count > 10:
            return 0.8
        elif suspicious_count > 5:
            return 0.6
        elif suspicious_count > 0:
            return 0.3
        
        return 0.0
    
    def report_suspicious_activity(self, ip: str, activity_type: str):
        """
        Report suspicious activity for an IP
        """
        self.suspicious_ips[ip] += 1
        logger.debug(f"Reported suspicious activity for {ip}: {activity_type}")

class AlertDatabase:
    """
    SQLite database for storing alerts and incidents
    """
    
    def __init__(self, db_path: str = "./logs/intrusion_detection.db"):
        self.db_path = db_path
        self._init_database()
    
    def _init_database(self):
        """
        Initialize SQLite database with required tables
        """
        try:
            # Create directory if it doesn't exist
            os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
            
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Create alerts table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    attack_type TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    destination_ip TEXT NOT NULL,
                    source_port INTEGER,
                    destination_port INTEGER,
                    protocol TEXT,
                    confidence REAL,
                    risk_score REAL,
                    flow_id TEXT,
                    description TEXT,
                    status TEXT DEFAULT 'ACTIVE',
                    raw_data TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # Create incidents table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    start_time TEXT NOT NULL,
                    end_time TEXT,
                    severity TEXT NOT NULL,
                    attack_type TEXT NOT NULL,
                    alert_count INTEGER,
                    total_flows INTEGER,
                    duration_minutes REAL,
                    status TEXT DEFAULT 'ACTIVE',
                    description TEXT,
                    raw_data TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # Create indexes
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_source_ip ON alerts(source_ip)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_incidents_start_time ON incidents(start_time)")
            
            conn.commit()
            conn.close()
            
            logger.info(f"Database initialized: {self.db_path}")
            
        except Exception as e:
            logger.error(f"Database initialization error: {e}")
    
    def store_alert(self, alert: SecurityAlert) -> bool:
        """
        Store security alert in database
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute("""
                INSERT OR REPLACE INTO alerts (
                    alert_id, timestamp, severity, attack_type, source_ip, destination_ip,
                    source_port, destination_port, protocol, confidence, risk_score,
                    flow_id, description, status, raw_data
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                alert.alert_id, alert.timestamp, alert.severity, alert.attack_type,
                alert.source_ip, alert.destination_ip, alert.source_port,
                alert.destination_port, alert.protocol, alert.confidence,
                alert.risk_score, alert.flow_id, alert.description,
                alert.status, json.dumps(alert.to_dict())
            ))
            
            conn.commit()
            conn.close()
            return True
            
        except Exception as e:
            logger.error(f"Error storing alert: {e}")
            return False
    
    def get_alerts(self, limit: int = 100, severity: str = None, 
                   start_time: str = None, end_time: str = None) -> List[Dict[str, Any]]:
        """
        Retrieve alerts from database
        """
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            query = "SELECT * FROM alerts WHERE 1=1"
            params = []
            
            if severity:
                query += " AND severity = ?"
                params.append(severity)
            
            if start_time:
                query += " AND timestamp >= ?"
                params.append(start_time)
            
            if end_time:
                query += " AND timestamp <= ?"
                params.append(end_time)
            
            query += " ORDER BY timestamp DESC LIMIT ?"
            params.append(limit)
            
            cursor.execute(query, params)
            rows = cursor.fetchall()
            
            alerts = [dict(row) for row in rows]
            conn.close()
            
            return alerts
            
        except Exception as e:
            logger.error(f"Error retrieving alerts: {e}")
            return []

class IntrusionDetectionSystem:
    """
    Main intrusion detection and logging system
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {
            "alert_thresholds": {
                "low_confidence": 0.5,
                "medium_confidence": 0.7,
                "high_confidence": 0.9,
                "critical_risk_score": 0.8
            },
            "incident_correlation": {
                "time_window_minutes": 10,
                "min_alerts_for_incident": 3,
                "same_source_threshold": 5
            },
            "logging": {
                "log_dir": "./logs",
                "alert_log_file": "security_alerts.log",
                "incident_log_file": "security_incidents.log",
                "csv_export": True,
                "json_export": True
            },
            "notifications": {
                "email_enabled": False,
                "email_smtp_server": "smtp.gmail.com",
                "email_smtp_port": 587,
                "email_username": "",
                "email_password": "",
                "email_recipients": [],
                "webhook_enabled": False,
                "webhook_url": ""
            },
            "response_actions": {
                "auto_block_enabled": False,
                "quarantine_enabled": False,
                "rate_limiting_enabled": True
            },
            "performance": {
                "max_queue_size": 10000,
                "batch_processing": True,
                "batch_size": 50,
                "processing_interval": 1.0
            }
        }
        
        # Initialize components
        self.threat_intel = ThreatIntelligence()
        self.database = AlertDatabase()
        
        # Processing queues
        self.prediction_queue = queue.Queue(maxsize=self.config["performance"]["max_queue_size"])
        self.alert_queue = queue.Queue(maxsize=self.config["performance"]["max_queue_size"])
        
        # Active incidents tracking
        self.active_incidents = {}
        self.incident_correlation_window = deque(maxlen=1000)
        
        # Statistics
        self.stats = {
            "predictions_processed": 0,
            "alerts_generated": 0,
            "incidents_created": 0,
            "false_positives": 0,
            "blocked_ips": 0,
            "notifications_sent": 0,
            "processing_errors": 0,
            "last_alert_time": None,
            "alert_rates": {
                "LOW": 0,
                "MEDIUM": 0,
                "HIGH": 0,
                "CRITICAL": 0
            }
        }
        
        # Threading control
        self.running = False
        self.processing_threads = []
        
        # Setup logging
        self._setup_logging()
    
    def _setup_logging(self):
        """
        Setup file logging for alerts and incidents
        """
        try:
            log_dir = self.config["logging"]["log_dir"]
            os.makedirs(log_dir, exist_ok=True)
            
            # Alert logger
            self.alert_logger = logging.getLogger("SecurityAlerts")
            alert_handler = logging.FileHandler(
                os.path.join(log_dir, self.config["logging"]["alert_log_file"])
            )
            alert_formatter = logging.Formatter(
                '%(asctime)s - %(levelname)s - %(message)s'
            )
            alert_handler.setFormatter(alert_formatter)
            self.alert_logger.addHandler(alert_handler)
            self.alert_logger.setLevel(logging.INFO)
            
            # Incident logger
            self.incident_logger = logging.getLogger("SecurityIncidents")
            incident_handler = logging.FileHandler(
                os.path.join(log_dir, self.config["logging"]["incident_log_file"])
            )
            incident_handler.setFormatter(alert_formatter)
            self.incident_logger.addHandler(incident_handler)
            self.incident_logger.setLevel(logging.INFO)
            
            logger.info("Logging setup completed")
            
        except Exception as e:
            logger.error(f"Logging setup error: {e}")
    
    def process_ml_prediction(self, prediction_data: Dict[str, Any]) -> Optional[SecurityAlert]:
        """
        Process ML prediction and generate security alert if needed
        
        Args:
            prediction_data: ML prediction result
            
        Returns:
            Security alert if threat detected, None otherwise
        """
        try:
            self.stats["predictions_processed"] += 1
            
            # Extract prediction information
            prediction = prediction_data.get('prediction', 'UNKNOWN')
            confidence = prediction_data.get('confidence', 0.0)
            risk_score = prediction_data.get('risk_score', 0.0)
            flow_id = prediction_data.get('flow_id', 'unknown')
            features = prediction_data.get('features_used', {})
            anomaly_indicators = prediction_data.get('anomaly_indicators', [])
            
            # Skip benign traffic with low confidence
            if prediction == 'BENIGN' and confidence > 0.8:
                return None
            
            # Determine alert severity
            severity = self._calculate_alert_severity(prediction, confidence, risk_score)
            
            # Skip low-severity alerts if confidence is too low
            if severity == 'LOW' and confidence < self.config["alert_thresholds"]["low_confidence"]:
                return None
            
            # Extract network information
            src_ip = features.get('src_ip', 'unknown')
            dst_ip = features.get('dst_ip', 'unknown')
            src_port = int(features.get('src_port', 0))
            dst_port = int(features.get('dst_port', features.get('Destination Port', 0)))
            protocol = features.get('protocol', 'unknown')
            
            # Enhance with threat intelligence
            if self.threat_intel.is_malicious_ip(src_ip):
                severity = 'CRITICAL'
                risk_score = max(risk_score, 0.9)
            
            reputation_score = self.threat_intel.get_reputation_score(src_ip)
            if reputation_score > 0.5:
                risk_score = max(risk_score, reputation_score)
            
            # Generate alert ID
            alert_id = self._generate_alert_id(flow_id, prediction, src_ip, dst_ip)
            
            # Create security alert
            alert = SecurityAlert(
                alert_id=alert_id,
                timestamp=datetime.now().isoformat(),
                severity=severity,
                attack_type=prediction,
                source_ip=src_ip,
                destination_ip=dst_ip,
                source_port=src_port,
                destination_port=dst_port,
                protocol=protocol,
                confidence=confidence,
                risk_score=risk_score,
                flow_id=flow_id,
                description=self._generate_alert_description(prediction, confidence, features),
                mitigation_actions=self._suggest_mitigation_actions(prediction, severity),
                raw_features=features,
                ml_prediction=prediction_data,
                anomaly_indicators=anomaly_indicators
            )
            
            # Update statistics
            self.stats["alerts_generated"] += 1
            self.stats["alert_rates"][severity] += 1
            self.stats["last_alert_time"] = alert.timestamp
            
            # Report suspicious activity
            self.threat_intel.report_suspicious_activity(src_ip, prediction)
            
            return alert
            
        except Exception as e:
            logger.error(f"Error processing ML prediction: {e}")
            self.stats["processing_errors"] += 1
            return None
    
    def _calculate_alert_severity(self, prediction: str, confidence: float, risk_score: float) -> str:
        """
        Calculate alert severity based on prediction and confidence
        """
        if risk_score >= self.config["alert_thresholds"]["critical_risk_score"]:
            return 'CRITICAL'
        
        if prediction in ['DDoS', 'DoS'] and confidence >= self.config["alert_thresholds"]["high_confidence"]:
            return 'HIGH'
        
        if prediction == 'BOTNET' and confidence >= self.config["alert_thresholds"]["medium_confidence"]:
            return 'HIGH'
        
        if prediction in ['PortScan', 'FTP-Patator', 'SSH-Patator']:
            if confidence >= self.config["alert_thresholds"]["high_confidence"]:
                return 'MEDIUM'
            elif confidence >= self.config["alert_thresholds"]["medium_confidence"]:
                return 'LOW'
        
        if confidence >= self.config["alert_thresholds"]["high_confidence"]:
            return 'MEDIUM'
        elif confidence >= self.config["alert_thresholds"]["medium_confidence"]:
            return 'LOW'
        
        return 'LOW'
    
    def _generate_alert_id(self, flow_id: str, prediction: str, src_ip: str, dst_ip: str) -> str:
        """
        Generate unique alert ID
        """
        timestamp = str(int(time.time() * 1000))
        data = f"{flow_id}_{prediction}_{src_ip}_{dst_ip}_{timestamp}"
        return hashlib.md5(data.encode()).hexdigest()[:16]
    
    def _generate_alert_description(self, prediction: str, confidence: float, features: Dict[str, Any]) -> str:
        """
        Generate human-readable alert description
        """
        descriptions = {
            'DDoS': f"Distributed Denial of Service attack detected with {confidence:.1%} confidence",
            'DoS': f"Denial of Service attack detected with {confidence:.1%} confidence",
            'BOTNET': f"Botnet activity detected with {confidence:.1%} confidence",
            'PortScan': f"Port scanning activity detected with {confidence:.1%} confidence",
            'FTP-Patator': f"FTP brute force attack detected with {confidence:.1%} confidence",
            'SSH-Patator': f"SSH brute force attack detected with {confidence:.1%} confidence"
        }
        
        base_description = descriptions.get(prediction, f"Suspicious activity ({prediction}) detected with {confidence:.1%} confidence")
        
        # Add flow details
        flow_details = []
        if features.get('Total Fwd Packets', 0) > 0:
            flow_details.append(f"{features['Total Fwd Packets']} forward packets")
        if features.get('Flow Duration', 0) > 0:
            flow_details.append(f"{features['Flow Duration']:.1f}s duration")
        if features.get('Flow Bytes/s', 0) > 0:
            flow_details.append(f"{features['Flow Bytes/s']:.0f} bytes/s")
        
        if flow_details:
            base_description += f" (Flow: {', '.join(flow_details)})"
        
        return base_description
    
    def _suggest_mitigation_actions(self, prediction: str, severity: str) -> List[str]:
        """
        Suggest mitigation actions based on attack type and severity
        """
        actions = []
        
        if prediction in ['DDoS', 'DoS']:
            actions.extend([
                "Implement rate limiting",
                "Enable DDoS protection",
                "Consider blocking source IP",
                "Monitor bandwidth usage"
            ])
        
        elif prediction == 'BOTNET':
            actions.extend([
                "Isolate affected systems",
                "Scan for malware",
                "Block C&C communications",
                "Update security policies"
            ])
        
        elif prediction == 'PortScan':
            actions.extend([
                "Block scanning IP",
                "Review firewall rules",
                "Monitor for follow-up attacks",
                "Check for open services"
            ])
        
        elif prediction in ['FTP-Patator', 'SSH-Patator']:
            actions.extend([
                "Implement account lockout",
                "Enable multi-factor authentication",
                "Block source IP",
                "Review access logs"
            ])
        
        # Add severity-based actions
        if severity in ['HIGH', 'CRITICAL']:
            actions.insert(0, "Immediate investigation required")
            actions.append("Notify security team")
        
        return actions
    
    def handle_security_alert(self, alert: SecurityAlert):
        """
        Handle security alert - logging, storage, notifications
        
        Args:
            alert: Security alert to handle
        """
        try:
            # Log alert
            self.alert_logger.info(f"ALERT [{alert.severity}] {alert.attack_type} from {alert.source_ip} to {alert.destination_ip}:{alert.destination_port} - {alert.description}")
            
            # Store in database
            self.database.store_alert(alert)
            
            # Export to files if enabled
            if self.config["logging"]["csv_export"]:
                self._export_alert_to_csv(alert)
            
            if self.config["logging"]["json_export"]:
                self._export_alert_to_json(alert)
            
            # Check for incident correlation
            self._check_incident_correlation(alert)
            
            # Send notifications
            if alert.severity in ['HIGH', 'CRITICAL']:
                self._send_notifications(alert)
            
            # Execute response actions
            self._execute_response_actions(alert)
            
            logger.info(f"Alert handled: {alert.alert_id} [{alert.severity}] {alert.attack_type}")
            
        except Exception as e:
            logger.error(f"Error handling alert: {e}")
    
    def _export_alert_to_csv(self, alert: SecurityAlert):
        """
        Export alert to CSV file
        """
        try:
            csv_file = os.path.join(self.config["logging"]["log_dir"], "alerts.csv")
            
            # Check if file exists to write header
            write_header = not os.path.exists(csv_file)
            
            with open(csv_file, 'a', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                
                if write_header:
                    writer.writerow([
                        'alert_id', 'timestamp', 'severity', 'attack_type',
                        'source_ip', 'destination_ip', 'source_port', 'destination_port',
                        'protocol', 'confidence', 'risk_score', 'flow_id', 'description'
                    ])
                
                writer.writerow([
                    alert.alert_id, alert.timestamp, alert.severity, alert.attack_type,
                    alert.source_ip, alert.destination_ip, alert.source_port,
                    alert.destination_port, alert.protocol, alert.confidence,
                    alert.risk_score, alert.flow_id, alert.description
                ])
                
        except Exception as e:
            logger.error(f"CSV export error: {e}")
    
    def _export_alert_to_json(self, alert: SecurityAlert):
        """
        Export alert to JSON file
        """
        try:
            json_file = os.path.join(self.config["logging"]["log_dir"], "alerts.json")
            
            # Append to JSON file
            with open(json_file, 'a', encoding='utf-8') as f:
                json.dump(alert.to_dict(), f)
                f.write('\n')
                
        except Exception as e:
            logger.error(f"JSON export error: {e}")
    
    def _check_incident_correlation(self, alert: SecurityAlert):
        """
        Check if alert should be correlated into an incident
        """
        try:
            # Add alert to correlation window
            self.incident_correlation_window.append({
                'alert': alert,
                'timestamp': datetime.fromisoformat(alert.timestamp)
            })
            
            # Check for incident patterns
            time_window = timedelta(minutes=self.config["incident_correlation"]["time_window_minutes"])
            current_time = datetime.fromisoformat(alert.timestamp)
            
            # Find related alerts in time window
            related_alerts = []
            for item in self.incident_correlation_window:
                if current_time - item['timestamp'] <= time_window:
                    related_alerts.append(item['alert'])
            
            # Check for incident criteria
            if len(related_alerts) >= self.config["incident_correlation"]["min_alerts_for_incident"]:
                # Check if alerts are from same source
                source_ips = [a.source_ip for a in related_alerts]
                same_source_count = max([source_ips.count(ip) for ip in set(source_ips)])
                
                if same_source_count >= self.config["incident_correlation"]["same_source_threshold"]:
                    self._create_incident(related_alerts)
            
        except Exception as e:
            logger.error(f"Incident correlation error: {e}")
    
    def _create_incident(self, alerts: List[SecurityAlert]):
        """
        Create security incident from correlated alerts
        """
        try:
            # Generate incident ID
            incident_id = f"INC_{int(time.time())}_{len(alerts)}"
            
            # Determine incident severity (highest alert severity)
            severities = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
            incident_severity = max([alert.severity for alert in alerts], key=lambda x: severities.index(x))
            
            # Determine primary attack type
            attack_types = [alert.attack_type for alert in alerts]
            primary_attack_type = max(set(attack_types), key=attack_types.count)
            
            # Calculate incident duration
            timestamps = [datetime.fromisoformat(alert.timestamp) for alert in alerts]
            start_time = min(timestamps)
            end_time = max(timestamps)
            duration_minutes = (end_time - start_time).total_seconds() / 60
            
            # Create incident report
            incident = IncidentReport(
                incident_id=incident_id,
                start_time=start_time.isoformat(),
                end_time=end_time.isoformat(),
                severity=incident_severity,
                attack_type=primary_attack_type,
                source_ips=list(set([alert.source_ip for alert in alerts])),
                target_ips=list(set([alert.destination_ip for alert in alerts])),
                alert_count=len(alerts),
                total_flows=len(set([alert.flow_id for alert in alerts])),
                duration_minutes=duration_minutes,
                status="ACTIVE",
                description=f"Security incident involving {len(alerts)} alerts of type {primary_attack_type}",
                timeline=[{
                    'timestamp': alert.timestamp,
                    'alert_id': alert.alert_id,
                    'severity': alert.severity,
                    'description': alert.description
                } for alert in alerts],
                impact_assessment={
                    'affected_systems': len(set([alert.destination_ip for alert in alerts])),
                    'attack_sources': len(set([alert.source_ip for alert in alerts])),
                    'total_risk_score': sum([alert.risk_score for alert in alerts]) / len(alerts)
                },
                response_actions=[
                    "Incident created and logged",
                    "Security team notified",
                    "Investigation initiated"
                ]
            )
            
            # Store incident
            self.active_incidents[incident_id] = incident
            
            # Log incident
            self.incident_logger.info(f"INCIDENT [{incident_severity}] {incident_id}: {incident.description}")
            
            # Update statistics
            self.stats["incidents_created"] += 1
            
            logger.info(f"Security incident created: {incident_id}")
            
        except Exception as e:
            logger.error(f"Incident creation error: {e}")
    
    def _send_notifications(self, alert: SecurityAlert):
        """
        Send notifications for high-severity alerts
        """
        try:
            if self.config["notifications"]["email_enabled"]:
                self._send_email_notification(alert)
            
            if self.config["notifications"]["webhook_enabled"]:
                self._send_webhook_notification(alert)
            
            self.stats["notifications_sent"] += 1
            
        except Exception as e:
            logger.error(f"Notification error: {e}")
    
    def _send_email_notification(self, alert: SecurityAlert):
        """
        Send email notification for alert
        """
        try:
            if not self.config["notifications"]["email_recipients"]:
                return
            
            # Create email message
            msg = MimeMultipart()
            msg['From'] = self.config["notifications"]["email_username"]
            msg['To'] = ", ".join(self.config["notifications"]["email_recipients"])
            msg['Subject'] = f"[SECURITY ALERT] {alert.severity} - {alert.attack_type}"
            
            # Email body
            body = f"""
            Security Alert Details:
            
            Alert ID: {alert.alert_id}
            Timestamp: {alert.timestamp}
            Severity: {alert.severity}
            Attack Type: {alert.attack_type}
            Source IP: {alert.source_ip}
            Destination: {alert.destination_ip}:{alert.destination_port}
            Protocol: {alert.protocol}
            Confidence: {alert.confidence:.1%}
            Risk Score: {alert.risk_score:.2f}
            
            Description: {alert.description}
            
            Suggested Actions:
            {chr(10).join(['- ' + action for action in alert.mitigation_actions])}
            
            Flow ID: {alert.flow_id}
            
            This is an automated alert from the ML-IDS system.
            """
            
            msg.attach(MimeText(body, 'plain'))
            
            # Send email
            server = smtplib.SMTP(self.config["notifications"]["email_smtp_server"], 
                                self.config["notifications"]["email_smtp_port"])
            server.starttls()
            server.login(self.config["notifications"]["email_username"], 
                        self.config["notifications"]["email_password"])
            
            text = msg.as_string()
            server.sendmail(msg['From'], self.config["notifications"]["email_recipients"], text)
            server.quit()
            
            logger.info(f"Email notification sent for alert {alert.alert_id}")
            
        except Exception as e:
            logger.error(f"Email notification error: {e}")
    
    def _execute_response_actions(self, alert: SecurityAlert):
        """
        Execute automated response actions
        """
        try:
            if alert.severity in ['HIGH', 'CRITICAL']:
                if self.config["response_actions"]["auto_block_enabled"]:
                    self._block_ip(alert.source_ip)
                
                if self.config["response_actions"]["rate_limiting_enabled"]:
                    self._apply_rate_limiting(alert.source_ip)
            
        except Exception as e:
            logger.error(f"Response action error: {e}")
    
    def _block_ip(self, ip: str):
        """
        Block IP address (placeholder implementation)
        """
        logger.info(f"[RESPONSE ACTION] Blocking IP: {ip}")
        self.stats["blocked_ips"] += 1
        # Implement actual IP blocking logic here
    
    def _apply_rate_limiting(self, ip: str):
        """
        Apply rate limiting to IP address (placeholder implementation)
        """
        logger.info(f"[RESPONSE ACTION] Applying rate limiting to IP: {ip}")
        # Implement actual rate limiting logic here
    
    def start_detection_system(self, num_threads: int = 2) -> bool:
        """
        Start the intrusion detection system
        
        Args:
            num_threads: Number of processing threads
        """
        try:
            self.running = True
            
            # Start processing threads
            for i in range(num_threads):
                thread = threading.Thread(
                    target=self._processing_worker,
                    args=(f"ids_worker_{i}",),
                    daemon=True
                )
                thread.start()
                self.processing_threads.append(thread)
            
            logger.info(f"Intrusion detection system started with {num_threads} workers")
            return True
            
        except Exception as e:
            logger.error(f"Failed to start detection system: {e}")
            return False
    
    def _processing_worker(self, worker_name: str):
        """
        Worker thread for processing predictions and alerts
        """
        logger.info(f"Started IDS worker: {worker_name}")
        
        while self.running:
            try:
                # Process ML predictions
                try:
                    prediction_data = self.prediction_queue.get(timeout=1.0)
                    alert = self.process_ml_prediction(prediction_data)
                    
                    if alert:
                        self.handle_security_alert(alert)
                    
                    self.prediction_queue.task_done()
                    
                except queue.Empty:
                    continue
                
                # Process alerts from queue
                try:
                    alert = self.alert_queue.get_nowait()
                    self.handle_security_alert(alert)
                    self.alert_queue.task_done()
                    
                except queue.Empty:
                    pass
                
            except Exception as e:
                logger.error(f"Worker {worker_name} error: {e}")
    
    def submit_prediction(self, prediction_data: Dict[str, Any]) -> bool:
        """
        Submit ML prediction for processing
        
        Args:
            prediction_data: ML prediction result
            
        Returns:
            True if prediction was queued successfully
        """
        try:
            self.prediction_queue.put(prediction_data, timeout=1.0)
            return True
        except queue.Full:
            logger.warning("Prediction queue is full, dropping request")
            return False
        except Exception as e:
            logger.error(f"Error submitting prediction: {e}")
            return False
    
    def submit_alert(self, alert: SecurityAlert) -> bool:
        """
        Submit security alert for processing
        
        Args:
            alert: Security alert
            
        Returns:
            True if alert was queued successfully
        """
        try:
            self.alert_queue.put(alert, timeout=1.0)
            return True
        except queue.Full:
            logger.warning("Alert queue is full, dropping request")
            return False
        except Exception as e:
            logger.error(f"Error submitting alert: {e}")
            return False
    
    def stop_detection_system(self):
        """
        Stop the intrusion detection system
        """
        logger.info("Stopping intrusion detection system")
        
        self.running = False
        
        # Wait for processing threads
        for thread in self.processing_threads:
            thread.join(timeout=5)
        
        logger.info("Intrusion detection system stopped")
    
    def get_stats(self) -> Dict[str, Any]:
        """
        Get detection system statistics
        """
        stats = self.stats.copy()
        stats["active_incidents"] = len(self.active_incidents)
        stats["queue_sizes"] = {
            "predictions": self.prediction_queue.qsize(),
            "alerts": self.alert_queue.qsize()
        }
        return stats
    
    def get_recent_alerts(self, limit: int = 50) -> List[Dict[str, Any]]:
        """
        Get recent security alerts
        """
        return self.database.get_alerts(limit=limit)
    
    def get_active_incidents(self) -> List[IncidentReport]:
        """
        Get active security incidents
        """
        return list(self.active_incidents.values())


if __name__ == "__main__":
    # Example usage
    config = {
        "logging": {
            "log_dir": "./logs",
            "csv_export": True,
            "json_export": True
        },
        "notifications": {
            "email_enabled": False
        }
    }
    
    ids = IntrusionDetectionSystem(config)
    
    try:
        # Start detection system
        if ids.start_detection_system(num_threads=2):
            print("Intrusion detection system started. Testing with sample data...")
            
            # Test with sample prediction
            test_prediction = {
                'flow_id': 'test_flow_001',
                'prediction': 'DDoS',
                'confidence': 0.85,
                'risk_score': 0.9,
                'features_used': {
                    'src_ip': '192.168.1.100',
                    'dst_ip': '10.0.0.1',
                    'src_port': 12345,
                    'Destination Port': 80,
                    'protocol': 'TCP',
                    'Total Fwd Packets': 1000,
                    'Flow Duration': 5.0,
                    'Flow Bytes/s': 100000
                },
                'anomaly_indicators': ['high_packet_rate', 'high_byte_rate']
            }
            
            # Submit prediction
            ids.submit_prediction(test_prediction)
            
            # Wait for processing
            time.sleep(2)
            
            # Print statistics
            stats = ids.get_stats()
            print(f"\nDetection Statistics: {json.dumps(stats, indent=2)}")
            
            # Get recent alerts
            alerts = ids.get_recent_alerts(limit=10)
            print(f"\nRecent Alerts: {len(alerts)} alerts found")
            for alert in alerts:
                print(f"  - {alert['severity']} {alert['attack_type']} from {alert['source_ip']}")
        
    except KeyboardInterrupt:
        print("\nStopping detection system...")
    finally:
        ids.stop_detection_system()