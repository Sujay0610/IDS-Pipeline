#!/usr/bin/env python3
"""
ML-IDS Pipeline Orchestrator
Coordinates the entire intrusion detection pipeline:
DPDK Ingestion -> Suricata Processing -> Kafka Streaming -> ML Inference -> Intrusion Detection
"""

import os
import sys
import json
import time
import logging
import threading
import signal
import queue
import subprocess
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional, Callable
from dataclasses import dataclass, asdict
from pathlib import Path
import configparser
import psutil

# Import pipeline components
try:
    from dpdk_ingestion import DPDKPacketCapture
    from suricata_processor import SuricataProcessor
    from kafka_streaming import KafkaStreaming
    from ml_inference_engine import MLInferenceEngine
    from intrusion_detection_system import IntrusionDetectionSystem
except ImportError as e:
    print(f"Error importing pipeline components: {e}")
    print("Make sure all pipeline modules are in the same directory")
    sys.exit(1)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger("Pipeline_Orchestrator")

@dataclass
class PipelineConfig:
    """
    Pipeline configuration
    """
    # DPDK Configuration
    dpdk_enabled: bool = True
    dpdk_interface: str = "eth0"
    dpdk_hugepages: int = 1024
    dpdk_cores: List[int] = None
    
    # Suricata Configuration
    suricata_config_path: str = "/etc/suricata/suricata.yaml"
    suricata_rules_path: str = "/var/lib/suricata/rules"
    suricata_log_dir: str = "./suricata_logs"
    
    # Kafka Configuration
    kafka_bootstrap_servers: str = "localhost:9092"
    kafka_topics: Dict[str, str] = None
    kafka_batch_size: int = 100
    
    # ML Configuration
    ml_model_path: str = "./intrusion_detection_model.joblib"
    ml_batch_size: int = 50
    ml_processing_interval: float = 1.0
    
    # IDS Configuration
    ids_alert_thresholds: Dict[str, float] = None
    ids_notification_enabled: bool = False
    ids_response_actions_enabled: bool = False
    
    # Performance Configuration
    max_queue_size: int = 10000
    processing_threads: int = 4
    monitoring_interval: float = 30.0
    
    # Logging Configuration
    log_level: str = "INFO"
    log_dir: str = "./logs"
    enable_file_logging: bool = True
    
    def __post_init__(self):
        if self.dpdk_cores is None:
            self.dpdk_cores = [0, 1]
        
        if self.kafka_topics is None:
            self.kafka_topics = {
                "network_features": "ml_ids_features",
                "ml_predictions": "ml_ids_predictions",
                "security_alerts": "ml_ids_alerts"
            }
        
        if self.ids_alert_thresholds is None:
            self.ids_alert_thresholds = {
                "low_confidence": 0.5,
                "medium_confidence": 0.7,
                "high_confidence": 0.9,
                "critical_risk_score": 0.8
            }

@dataclass
class PipelineStats:
    """
    Pipeline performance statistics
    """
    start_time: str
    uptime_seconds: float
    packets_captured: int
    features_extracted: int
    predictions_made: int
    alerts_generated: int
    incidents_created: int
    processing_errors: int
    
    # Component status
    dpdk_status: str
    suricata_status: str
    kafka_status: str
    ml_engine_status: str
    ids_status: str
    
    # Performance metrics
    packets_per_second: float
    features_per_second: float
    predictions_per_second: float
    alerts_per_second: float
    
    # Resource usage
    cpu_usage_percent: float
    memory_usage_mb: float
    disk_usage_mb: float
    
    # Queue sizes
    queue_sizes: Dict[str, int]
    
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

class PipelineOrchestrator:
    """
    Main pipeline orchestrator that coordinates all components
    """
    
    def __init__(self, config: PipelineConfig = None, config_file: str = None):
        # Load configuration
        if config_file and os.path.exists(config_file):
            self.config = self._load_config_from_file(config_file)
        else:
            self.config = config or PipelineConfig()
        
        # Setup logging
        self._setup_logging()
        
        # Initialize components
        self.components = {}
        self.component_threads = {}
        self.component_status = {}
        
        # Pipeline state
        self.running = False
        self.start_time = None
        self.shutdown_event = threading.Event()
        
        # Statistics
        self.stats = {
            "packets_captured": 0,
            "features_extracted": 0,
            "predictions_made": 0,
            "alerts_generated": 0,
            "incidents_created": 0,
            "processing_errors": 0
        }
        
        # Inter-component queues
        self.packet_queue = queue.Queue(maxsize=self.config.max_queue_size)
        self.feature_queue = queue.Queue(maxsize=self.config.max_queue_size)
        self.prediction_queue = queue.Queue(maxsize=self.config.max_queue_size)
        self.alert_queue = queue.Queue(maxsize=self.config.max_queue_size)
        
        # Monitoring
        self.monitoring_thread = None
        self.last_stats_time = time.time()
        self.last_stats = self.stats.copy()
        
        # Signal handlers
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
        
        logger.info("Pipeline orchestrator initialized")
    
    def _setup_logging(self):
        """
        Setup logging configuration
        """
        try:
            # Set log level
            log_level = getattr(logging, self.config.log_level.upper())
            logging.getLogger().setLevel(log_level)
            
            if self.config.enable_file_logging:
                # Create log directory
                os.makedirs(self.config.log_dir, exist_ok=True)
                
                # Add file handler
                file_handler = logging.FileHandler(
                    os.path.join(self.config.log_dir, "pipeline.log")
                )
                file_formatter = logging.Formatter(
                    '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
                )
                file_handler.setFormatter(file_formatter)
                logging.getLogger().addHandler(file_handler)
            
            logger.info("Logging configured successfully")
            
        except Exception as e:
            logger.error(f"Logging setup error: {e}")
    
    def _load_config_from_file(self, config_file: str) -> PipelineConfig:
        """
        Load configuration from file
        """
        try:
            if config_file.endswith('.json'):
                with open(config_file, 'r') as f:
                    config_data = json.load(f)
                return PipelineConfig(**config_data)
            
            elif config_file.endswith('.ini'):
                config_parser = configparser.ConfigParser()
                config_parser.read(config_file)
                
                # Convert INI to dict and create config
                config_data = {}
                for section in config_parser.sections():
                    for key, value in config_parser[section].items():
                        # Try to convert to appropriate type
                        try:
                            if value.lower() in ['true', 'false']:
                                config_data[key] = value.lower() == 'true'
                            elif value.isdigit():
                                config_data[key] = int(value)
                            elif '.' in value and value.replace('.', '').isdigit():
                                config_data[key] = float(value)
                            else:
                                config_data[key] = value
                        except:
                            config_data[key] = value
                
                return PipelineConfig(**config_data)
            
            else:
                logger.error(f"Unsupported config file format: {config_file}")
                return PipelineConfig()
                
        except Exception as e:
            logger.error(f"Error loading config file {config_file}: {e}")
            return PipelineConfig()
    
    def _signal_handler(self, signum, frame):
        """
        Handle shutdown signals
        """
        logger.info(f"Received signal {signum}, initiating shutdown")
        self.shutdown()
    
    def initialize_components(self) -> bool:
        """
        Initialize all pipeline components
        
        Returns:
            True if all components initialized successfully
        """
        try:
            logger.info("Initializing pipeline components...")
            
            # Initialize DPDK packet capture
            if self.config.dpdk_enabled:
                try:
                    self.components['dpdk'] = DPDKPacketCapture(
                        interface=self.config.dpdk_interface,
                        hugepages=self.config.dpdk_hugepages,
                        cores=self.config.dpdk_cores
                    )
                    self.component_status['dpdk'] = 'initialized'
                    logger.info("DPDK component initialized")
                except Exception as e:
                    logger.error(f"DPDK initialization failed: {e}")
                    self.component_status['dpdk'] = 'failed'
                    # Continue without DPDK for testing
            
            # Initialize Suricata processor
            try:
                self.components['suricata'] = SuricataProcessor(
                    config_path=self.config.suricata_config_path,
                    rules_path=self.config.suricata_rules_path,
                    log_dir=self.config.suricata_log_dir
                )
                self.component_status['suricata'] = 'initialized'
                logger.info("Suricata component initialized")
            except Exception as e:
                logger.error(f"Suricata initialization failed: {e}")
                self.component_status['suricata'] = 'failed'
                return False
            
            # Initialize Kafka streaming
            try:
                self.components['kafka'] = KafkaStreaming(
                    bootstrap_servers=self.config.kafka_bootstrap_servers,
                    topics=self.config.kafka_topics
                )
                self.component_status['kafka'] = 'initialized'
                logger.info("Kafka component initialized")
            except Exception as e:
                logger.error(f"Kafka initialization failed: {e}")
                self.component_status['kafka'] = 'failed'
                return False
            
            # Initialize ML inference engine
            try:
                self.components['ml_engine'] = MLInferenceEngine(
                    model_path=self.config.ml_model_path,
                    batch_size=self.config.ml_batch_size,
                    processing_interval=self.config.ml_processing_interval
                )
                self.component_status['ml_engine'] = 'initialized'
                logger.info("ML inference engine initialized")
            except Exception as e:
                logger.error(f"ML engine initialization failed: {e}")
                self.component_status['ml_engine'] = 'failed'
                return False
            
            # Initialize intrusion detection system
            try:
                ids_config = {
                    "alert_thresholds": self.config.ids_alert_thresholds,
                    "notifications": {
                        "email_enabled": self.config.ids_notification_enabled
                    },
                    "response_actions": {
                        "auto_block_enabled": self.config.ids_response_actions_enabled
                    },
                    "logging": {
                        "log_dir": self.config.log_dir
                    }
                }
                
                self.components['ids'] = IntrusionDetectionSystem(ids_config)
                self.component_status['ids'] = 'initialized'
                logger.info("Intrusion detection system initialized")
            except Exception as e:
                logger.error(f"IDS initialization failed: {e}")
                self.component_status['ids'] = 'failed'
                return False
            
            logger.info("All pipeline components initialized successfully")
            return True
            
        except Exception as e:
            logger.error(f"Component initialization error: {e}")
            return False
    
    def start_pipeline(self) -> bool:
        """
        Start the complete pipeline
        
        Returns:
            True if pipeline started successfully
        """
        try:
            if self.running:
                logger.warning("Pipeline is already running")
                return True
            
            logger.info("Starting ML-IDS pipeline...")
            
            # Initialize components if not already done
            if not self.components:
                if not self.initialize_components():
                    logger.error("Failed to initialize components")
                    return False
            
            self.running = True
            self.start_time = datetime.now()
            
            # Start Kafka streaming
            if 'kafka' in self.components:
                if self.components['kafka'].start_streaming():
                    self.component_status['kafka'] = 'running'
                    logger.info("Kafka streaming started")
                else:
                    logger.error("Failed to start Kafka streaming")
                    return False
            
            # Start ML inference engine
            if 'ml_engine' in self.components:
                if self.components['ml_engine'].start_processing():
                    self.component_status['ml_engine'] = 'running'
                    logger.info("ML inference engine started")
                else:
                    logger.error("Failed to start ML inference engine")
                    return False
            
            # Start intrusion detection system
            if 'ids' in self.components:
                if self.components['ids'].start_detection_system():
                    self.component_status['ids'] = 'running'
                    logger.info("Intrusion detection system started")
                else:
                    logger.error("Failed to start intrusion detection system")
                    return False
            
            # Start Suricata processor
            if 'suricata' in self.components:
                if self.components['suricata'].start_processing():
                    self.component_status['suricata'] = 'running'
                    logger.info("Suricata processor started")
                else:
                    logger.error("Failed to start Suricata processor")
                    return False
            
            # Start DPDK packet capture (if enabled)
            if 'dpdk' in self.components and self.component_status.get('dpdk') == 'initialized':
                try:
                    dpdk_thread = threading.Thread(
                        target=self._dpdk_capture_worker,
                        daemon=True
                    )
                    dpdk_thread.start()
                    self.component_threads['dpdk'] = dpdk_thread
                    self.component_status['dpdk'] = 'running'
                    logger.info("DPDK packet capture started")
                except Exception as e:
                    logger.error(f"Failed to start DPDK capture: {e}")
                    self.component_status['dpdk'] = 'failed'
            
            # Start pipeline coordination workers
            self._start_coordination_workers()
            
            # Start monitoring
            self.monitoring_thread = threading.Thread(
                target=self._monitoring_worker,
                daemon=True
            )
            self.monitoring_thread.start()
            
            logger.info("ML-IDS pipeline started successfully")
            return True
            
        except Exception as e:
            logger.error(f"Pipeline start error: {e}")
            self.running = False
            return False
    
    def _start_coordination_workers(self):
        """
        Start worker threads for pipeline coordination
        """
        # Feature processing worker
        feature_worker = threading.Thread(
            target=self._feature_processing_worker,
            daemon=True
        )
        feature_worker.start()
        self.component_threads['feature_worker'] = feature_worker
        
        # Prediction processing worker
        prediction_worker = threading.Thread(
            target=self._prediction_processing_worker,
            daemon=True
        )
        prediction_worker.start()
        self.component_threads['prediction_worker'] = prediction_worker
        
        # Alert processing worker
        alert_worker = threading.Thread(
            target=self._alert_processing_worker,
            daemon=True
        )
        alert_worker.start()
        self.component_threads['alert_worker'] = alert_worker
        
        logger.info("Pipeline coordination workers started")
    
    def _dpdk_capture_worker(self):
        """
        DPDK packet capture worker
        """
        logger.info("DPDK capture worker started")
        
        try:
            dpdk_capture = self.components['dpdk']
            
            def packet_handler(packet_data):
                try:
                    self.packet_queue.put(packet_data, timeout=0.1)
                    self.stats["packets_captured"] += 1
                except queue.Full:
                    logger.warning("Packet queue full, dropping packet")
                except Exception as e:
                    logger.error(f"Packet handler error: {e}")
            
            # Start packet capture
            dpdk_capture.start_capture(packet_handler)
            
        except Exception as e:
            logger.error(f"DPDK capture worker error: {e}")
            self.component_status['dpdk'] = 'error'
    
    def _feature_processing_worker(self):
        """
        Feature extraction and processing worker
        """
        logger.info("Feature processing worker started")
        
        while self.running:
            try:
                # Get packet data from queue
                try:
                    packet_data = self.packet_queue.get(timeout=1.0)
                except queue.Empty:
                    continue
                
                # Process with Suricata (simulated for now)
                if 'suricata' in self.components:
                    try:
                        # In real implementation, this would process the packet
                        # For now, we'll simulate feature extraction
                        features = self._simulate_feature_extraction(packet_data)
                        
                        if features:
                            # Send to Kafka
                            if 'kafka' in self.components:
                                self.components['kafka'].produce_network_features(features)
                            
                            # Queue for ML processing
                            self.feature_queue.put(features, timeout=0.1)
                            self.stats["features_extracted"] += 1
                    
                    except Exception as e:
                        logger.error(f"Feature extraction error: {e}")
                        self.stats["processing_errors"] += 1
                
                self.packet_queue.task_done()
                
            except Exception as e:
                logger.error(f"Feature processing worker error: {e}")
    
    def _prediction_processing_worker(self):
        """
        ML prediction processing worker
        """
        logger.info("Prediction processing worker started")
        
        while self.running:
            try:
                # Get features from queue
                try:
                    features = self.feature_queue.get(timeout=1.0)
                except queue.Empty:
                    continue
                
                # Process with ML engine
                if 'ml_engine' in self.components:
                    try:
                        # Submit features for prediction
                        self.components['ml_engine'].submit_features(features)
                        
                        # Get prediction results
                        results = self.components['ml_engine'].get_results(timeout=0.1)
                        
                        for result in results:
                            # Send to Kafka
                            if 'kafka' in self.components:
                                self.components['kafka'].produce_ml_prediction(result)
                            
                            # Queue for IDS processing
                            self.prediction_queue.put(result, timeout=0.1)
                            self.stats["predictions_made"] += 1
                    
                    except Exception as e:
                        logger.error(f"ML prediction error: {e}")
                        self.stats["processing_errors"] += 1
                
                self.feature_queue.task_done()
                
            except Exception as e:
                logger.error(f"Prediction processing worker error: {e}")
    
    def _alert_processing_worker(self):
        """
        Alert processing worker
        """
        logger.info("Alert processing worker started")
        
        while self.running:
            try:
                # Get predictions from queue
                try:
                    prediction = self.prediction_queue.get(timeout=1.0)
                except queue.Empty:
                    continue
                
                # Process with IDS
                if 'ids' in self.components:
                    try:
                        # Submit prediction to IDS
                        self.components['ids'].submit_prediction(prediction)
                        
                        # Check if alert was generated
                        if prediction.get('prediction', 'BENIGN') != 'BENIGN':
                            self.stats["alerts_generated"] += 1
                            
                            # Send alert to Kafka
                            if 'kafka' in self.components:
                                alert_data = {
                                    'timestamp': datetime.now().isoformat(),
                                    'prediction': prediction,
                                    'severity': 'MEDIUM',  # Would be calculated by IDS
                                    'source_ip': prediction.get('features_used', {}).get('src_ip', 'unknown')
                                }
                                self.components['kafka'].produce_security_alert(alert_data)
                    
                    except Exception as e:
                        logger.error(f"IDS processing error: {e}")
                        self.stats["processing_errors"] += 1
                
                self.prediction_queue.task_done()
                
            except Exception as e:
                logger.error(f"Alert processing worker error: {e}")
    
    def _simulate_feature_extraction(self, packet_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Simulate feature extraction from packet data
        (In real implementation, this would be done by Suricata)
        """
        try:
            # Simulate CICIDS2017 features
            features = {
                'flow_id': f"flow_{int(time.time() * 1000000) % 1000000}",
                'src_ip': packet_data.get('src_ip', '192.168.1.100'),
                'dst_ip': packet_data.get('dst_ip', '10.0.0.1'),
                'src_port': packet_data.get('src_port', 12345),
                'Destination Port': packet_data.get('dst_port', 80),
                'protocol': packet_data.get('protocol', 'TCP'),
                'Flow Duration': packet_data.get('duration', 1.0),
                'Total Fwd Packets': packet_data.get('fwd_packets', 10),
                'Total Backward Packets': packet_data.get('bwd_packets', 8),
                'Total Length of Fwd Packets': packet_data.get('fwd_bytes', 1500),
                'Total Length of Bwd Packets': packet_data.get('bwd_bytes', 1200),
                'Fwd Packet Length Max': packet_data.get('fwd_max_len', 150),
                'Fwd Packet Length Min': packet_data.get('fwd_min_len', 50),
                'Fwd Packet Length Mean': packet_data.get('fwd_mean_len', 100),
                'Fwd Packet Length Std': packet_data.get('fwd_std_len', 25),
                'Bwd Packet Length Max': packet_data.get('bwd_max_len', 140),
                'Bwd Packet Length Min': packet_data.get('bwd_min_len', 45),
                'Bwd Packet Length Mean': packet_data.get('bwd_mean_len', 95),
                'Bwd Packet Length Std': packet_data.get('bwd_std_len', 20),
                'Flow Bytes/s': packet_data.get('bytes_per_sec', 2700),
                'Flow Packets/s': packet_data.get('packets_per_sec', 18),
                'Flow IAT Mean': packet_data.get('iat_mean', 0.1),
                'Flow IAT Std': packet_data.get('iat_std', 0.05),
                'Flow IAT Max': packet_data.get('iat_max', 0.2),
                'Flow IAT Min': packet_data.get('iat_min', 0.01),
                'Fwd IAT Total': packet_data.get('fwd_iat_total', 0.9),
                'Fwd IAT Mean': packet_data.get('fwd_iat_mean', 0.09),
                'Fwd IAT Std': packet_data.get('fwd_iat_std', 0.04),
                'Fwd IAT Max': packet_data.get('fwd_iat_max', 0.18),
                'Fwd IAT Min': packet_data.get('fwd_iat_min', 0.01),
                'Bwd IAT Total': packet_data.get('bwd_iat_total', 0.7),
                'Bwd IAT Mean': packet_data.get('bwd_iat_mean', 0.08),
                'Bwd IAT Std': packet_data.get('bwd_iat_std', 0.03),
                'Bwd IAT Max': packet_data.get('bwd_iat_max', 0.15),
                'Bwd IAT Min': packet_data.get('bwd_iat_min', 0.01)
            }
            
            # Add remaining features with default values
            remaining_features = {
                'Fwd PSH Flags': 0, 'Bwd PSH Flags': 0, 'Fwd URG Flags': 0, 'Bwd URG Flags': 0,
                'Fwd Header Length': 20, 'Bwd Header Length': 20, 'Fwd Packets/s': 10,
                'Bwd Packets/s': 8, 'Min Packet Length': 45, 'Max Packet Length': 150,
                'Packet Length Mean': 97.5, 'Packet Length Std': 22.5, 'Packet Length Variance': 506.25,
                'FIN Flag Count': 0, 'SYN Flag Count': 1, 'RST Flag Count': 0, 'PSH Flag Count': 0,
                'ACK Flag Count': 1, 'URG Flag Count': 0, 'CWE Flag Count': 0, 'ECE Flag Count': 0,
                'Down/Up Ratio': 0.8, 'Average Packet Size': 97.5, 'Avg Fwd Segment Size': 100,
                'Avg Bwd Segment Size': 95, 'Fwd Header Length.1': 20, 'Fwd Avg Bytes/Bulk': 0,
                'Fwd Avg Packets/Bulk': 0, 'Fwd Avg Bulk Rate': 0, 'Bwd Avg Bytes/Bulk': 0,
                'Bwd Avg Packets/Bulk': 0, 'Bwd Avg Bulk Rate': 0, 'Subflow Fwd Packets': 10,
                'Subflow Fwd Bytes': 1500, 'Subflow Bwd Packets': 8, 'Subflow Bwd Bytes': 1200,
                'Init_Win_bytes_forward': 8192, 'Init_Win_bytes_backward': 8192,
                'act_data_pkt_fwd': 10, 'min_seg_size_forward': 50, 'Active Mean': 0.5,
                'Active Std': 0.1, 'Active Max': 0.8, 'Active Min': 0.2, 'Idle Mean': 0.1,
                'Idle Std': 0.05, 'Idle Max': 0.2, 'Idle Min': 0.01
            }
            
            features.update(remaining_features)
            
            return features
            
        except Exception as e:
            logger.error(f"Feature simulation error: {e}")
            return None
    
    def _monitoring_worker(self):
        """
        System monitoring worker
        """
        logger.info("Monitoring worker started")
        
        while self.running:
            try:
                time.sleep(self.config.monitoring_interval)
                
                # Collect and log statistics
                stats = self.get_pipeline_stats()
                
                logger.info(f"Pipeline Stats - Packets: {stats.packets_captured}, "
                          f"Features: {stats.features_extracted}, "
                          f"Predictions: {stats.predictions_made}, "
                          f"Alerts: {stats.alerts_generated}, "
                          f"CPU: {stats.cpu_usage_percent:.1f}%, "
                          f"Memory: {stats.memory_usage_mb:.1f}MB")
                
                # Check component health
                self._check_component_health()
                
            except Exception as e:
                logger.error(f"Monitoring worker error: {e}")
    
    def _check_component_health(self):
        """
        Check health of all pipeline components
        """
        try:
            for component_name, component in self.components.items():
                try:
                    if hasattr(component, 'get_health_status'):
                        health = component.get_health_status()
                        if not health.get('healthy', True):
                            logger.warning(f"Component {component_name} health check failed: {health}")
                            self.component_status[component_name] = 'unhealthy'
                        else:
                            if self.component_status.get(component_name) == 'unhealthy':
                                logger.info(f"Component {component_name} recovered")
                                self.component_status[component_name] = 'running'
                except Exception as e:
                    logger.error(f"Health check error for {component_name}: {e}")
                    self.component_status[component_name] = 'error'
        
        except Exception as e:
            logger.error(f"Component health check error: {e}")
    
    def get_pipeline_stats(self) -> PipelineStats:
        """
        Get comprehensive pipeline statistics
        """
        try:
            current_time = time.time()
            uptime = current_time - self.start_time.timestamp() if self.start_time else 0
            
            # Calculate rates
            time_diff = current_time - self.last_stats_time
            if time_diff > 0:
                packets_per_second = (self.stats["packets_captured"] - self.last_stats["packets_captured"]) / time_diff
                features_per_second = (self.stats["features_extracted"] - self.last_stats["features_extracted"]) / time_diff
                predictions_per_second = (self.stats["predictions_made"] - self.last_stats["predictions_made"]) / time_diff
                alerts_per_second = (self.stats["alerts_generated"] - self.last_stats["alerts_generated"]) / time_diff
            else:
                packets_per_second = features_per_second = predictions_per_second = alerts_per_second = 0
            
            # Get system resource usage
            process = psutil.Process()
            cpu_usage = process.cpu_percent()
            memory_info = process.memory_info()
            memory_usage_mb = memory_info.rss / 1024 / 1024
            
            # Get disk usage
            disk_usage = psutil.disk_usage(self.config.log_dir)
            disk_usage_mb = disk_usage.used / 1024 / 1024
            
            # Get queue sizes
            queue_sizes = {
                'packets': self.packet_queue.qsize(),
                'features': self.feature_queue.qsize(),
                'predictions': self.prediction_queue.qsize(),
                'alerts': self.alert_queue.qsize()
            }
            
            # Add component-specific queue sizes
            for name, component in self.components.items():
                if hasattr(component, 'get_stats'):
                    comp_stats = component.get_stats()
                    if 'queue_sizes' in comp_stats:
                        queue_sizes.update({f"{name}_{k}": v for k, v in comp_stats['queue_sizes'].items()})
            
            stats = PipelineStats(
                start_time=self.start_time.isoformat() if self.start_time else "",
                uptime_seconds=uptime,
                packets_captured=self.stats["packets_captured"],
                features_extracted=self.stats["features_extracted"],
                predictions_made=self.stats["predictions_made"],
                alerts_generated=self.stats["alerts_generated"],
                incidents_created=self.stats["incidents_created"],
                processing_errors=self.stats["processing_errors"],
                dpdk_status=self.component_status.get('dpdk', 'disabled'),
                suricata_status=self.component_status.get('suricata', 'unknown'),
                kafka_status=self.component_status.get('kafka', 'unknown'),
                ml_engine_status=self.component_status.get('ml_engine', 'unknown'),
                ids_status=self.component_status.get('ids', 'unknown'),
                packets_per_second=packets_per_second,
                features_per_second=features_per_second,
                predictions_per_second=predictions_per_second,
                alerts_per_second=alerts_per_second,
                cpu_usage_percent=cpu_usage,
                memory_usage_mb=memory_usage_mb,
                disk_usage_mb=disk_usage_mb,
                queue_sizes=queue_sizes
            )
            
            # Update last stats
            self.last_stats = self.stats.copy()
            self.last_stats_time = current_time
            
            return stats
            
        except Exception as e:
            logger.error(f"Error getting pipeline stats: {e}")
            return PipelineStats(
                start_time="", uptime_seconds=0, packets_captured=0, features_extracted=0,
                predictions_made=0, alerts_generated=0, incidents_created=0, processing_errors=0,
                dpdk_status="error", suricata_status="error", kafka_status="error",
                ml_engine_status="error", ids_status="error", packets_per_second=0,
                features_per_second=0, predictions_per_second=0, alerts_per_second=0,
                cpu_usage_percent=0, memory_usage_mb=0, disk_usage_mb=0, queue_sizes={}
            )
    
    def simulate_traffic(self, duration_seconds: int = 60, packets_per_second: int = 100):
        """
        Simulate network traffic for testing
        
        Args:
            duration_seconds: How long to simulate traffic
            packets_per_second: Rate of packet generation
        """
        logger.info(f"Starting traffic simulation: {packets_per_second} pps for {duration_seconds}s")
        
        import random
        
        start_time = time.time()
        packet_count = 0
        
        while time.time() - start_time < duration_seconds and self.running:
            try:
                # Generate simulated packet
                packet_data = {
                    'src_ip': f"192.168.1.{random.randint(1, 254)}",
                    'dst_ip': f"10.0.0.{random.randint(1, 254)}",
                    'src_port': random.randint(1024, 65535),
                    'dst_port': random.choice([80, 443, 22, 21, 25, 53, 8080]),
                    'protocol': random.choice(['TCP', 'UDP', 'ICMP']),
                    'duration': random.uniform(0.1, 10.0),
                    'fwd_packets': random.randint(1, 100),
                    'bwd_packets': random.randint(1, 80),
                    'fwd_bytes': random.randint(100, 2000),
                    'bwd_bytes': random.randint(100, 1800),
                    'bytes_per_sec': random.randint(1000, 50000),
                    'packets_per_sec': random.randint(10, 200)
                }
                
                # Occasionally generate suspicious traffic
                if random.random() < 0.1:  # 10% chance
                    packet_data.update({
                        'fwd_packets': random.randint(1000, 5000),  # High packet count
                        'bytes_per_sec': random.randint(100000, 1000000),  # High bandwidth
                        'packets_per_sec': random.randint(500, 2000)  # High packet rate
                    })
                
                # Submit packet to pipeline
                try:
                    self.packet_queue.put(packet_data, timeout=0.1)
                    packet_count += 1
                except queue.Full:
                    logger.warning("Packet queue full during simulation")
                
                # Control rate
                time.sleep(1.0 / packets_per_second)
                
            except Exception as e:
                logger.error(f"Traffic simulation error: {e}")
        
        logger.info(f"Traffic simulation completed: {packet_count} packets generated")
    
    def shutdown(self):
        """
        Gracefully shutdown the pipeline
        """
        logger.info("Shutting down ML-IDS pipeline...")
        
        self.running = False
        self.shutdown_event.set()
        
        # Stop components
        for name, component in self.components.items():
            try:
                if hasattr(component, 'stop_processing'):
                    component.stop_processing()
                elif hasattr(component, 'stop_streaming'):
                    component.stop_streaming()
                elif hasattr(component, 'stop_detection_system'):
                    component.stop_detection_system()
                elif hasattr(component, 'stop_capture'):
                    component.stop_capture()
                
                self.component_status[name] = 'stopped'
                logger.info(f"Component {name} stopped")
                
            except Exception as e:
                logger.error(f"Error stopping component {name}: {e}")
        
        # Wait for threads to finish
        for name, thread in self.component_threads.items():
            try:
                thread.join(timeout=5)
                logger.info(f"Thread {name} joined")
            except Exception as e:
                logger.error(f"Error joining thread {name}: {e}")
        
        # Wait for monitoring thread
        if self.monitoring_thread:
            try:
                self.monitoring_thread.join(timeout=5)
            except Exception as e:
                logger.error(f"Error joining monitoring thread: {e}")
        
        logger.info("ML-IDS pipeline shutdown completed")
    
    def is_running(self) -> bool:
        """
        Check if pipeline is running
        """
        return self.running
    
    def get_component_status(self) -> Dict[str, str]:
        """
        Get status of all components
        """
        return self.component_status.copy()


def create_default_config_file(config_path: str = "pipeline_config.json"):
    """
    Create a default configuration file
    """
    default_config = {
        "dpdk_enabled": False,  # Disabled by default for testing
        "dpdk_interface": "eth0",
        "dpdk_hugepages": 1024,
        "dpdk_cores": [0, 1],
        "suricata_config_path": "./suricata.yaml",
        "suricata_rules_path": "./rules",
        "suricata_log_dir": "./suricata_logs",
        "kafka_bootstrap_servers": "localhost:9092",
        "kafka_topics": {
            "network_features": "ml_ids_features",
            "ml_predictions": "ml_ids_predictions",
            "security_alerts": "ml_ids_alerts"
        },
        "ml_model_path": "./intrusion_detection_model.joblib",
        "ml_batch_size": 50,
        "ml_processing_interval": 1.0,
        "ids_alert_thresholds": {
            "low_confidence": 0.5,
            "medium_confidence": 0.7,
            "high_confidence": 0.9,
            "critical_risk_score": 0.8
        },
        "ids_notification_enabled": False,
        "ids_response_actions_enabled": False,
        "max_queue_size": 10000,
        "processing_threads": 4,
        "monitoring_interval": 30.0,
        "log_level": "INFO",
        "log_dir": "./logs",
        "enable_file_logging": True
    }
    
    try:
        with open(config_path, 'w') as f:
            json.dump(default_config, f, indent=2)
        print(f"Default configuration created: {config_path}")
    except Exception as e:
        print(f"Error creating config file: {e}")


if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description="ML-IDS Pipeline Orchestrator")
    parser.add_argument("--config", "-c", help="Configuration file path")
    parser.add_argument("--create-config", action="store_true", help="Create default configuration file")
    parser.add_argument("--simulate", "-s", type=int, default=0, help="Simulate traffic for N seconds")
    parser.add_argument("--rate", "-r", type=int, default=100, help="Simulation packet rate (pps)")
    
    args = parser.parse_args()
    
    if args.create_config:
        create_default_config_file()
        sys.exit(0)
    
    # Create and start pipeline
    try:
        orchestrator = PipelineOrchestrator(config_file=args.config)
        
        if orchestrator.start_pipeline():
            print("ML-IDS Pipeline started successfully")
            print("Press Ctrl+C to stop")
            
            # Run traffic simulation if requested
            if args.simulate > 0:
                simulation_thread = threading.Thread(
                    target=orchestrator.simulate_traffic,
                    args=(args.simulate, args.rate),
                    daemon=True
                )
                simulation_thread.start()
            
            # Keep running until interrupted
            try:
                while orchestrator.is_running():
                    time.sleep(1)
                    
                    # Print stats every 30 seconds
                    if int(time.time()) % 30 == 0:
                        stats = orchestrator.get_pipeline_stats()
                        print(f"\nPipeline Status:")
                        print(f"  Uptime: {stats.uptime_seconds:.1f}s")
                        print(f"  Packets: {stats.packets_captured} ({stats.packets_per_second:.1f}/s)")
                        print(f"  Features: {stats.features_extracted} ({stats.features_per_second:.1f}/s)")
                        print(f"  Predictions: {stats.predictions_made} ({stats.predictions_per_second:.1f}/s)")
                        print(f"  Alerts: {stats.alerts_generated} ({stats.alerts_per_second:.1f}/s)")
                        print(f"  CPU: {stats.cpu_usage_percent:.1f}%, Memory: {stats.memory_usage_mb:.1f}MB")
                        print(f"  Component Status: {orchestrator.get_component_status()}")
                        time.sleep(1)  # Avoid printing multiple times in the same second
            
            except KeyboardInterrupt:
                print("\nShutdown requested by user")
        
        else:
            print("Failed to start ML-IDS Pipeline")
            sys.exit(1)
    
    except Exception as e:
        logger.error(f"Pipeline error: {e}")
        sys.exit(1)
    
    finally:
        if 'orchestrator' in locals():
            orchestrator.shutdown()
        print("Pipeline shutdown completed")