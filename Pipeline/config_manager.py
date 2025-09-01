#!/usr/bin/env python3
"""
Configuration Management System
Provides centralized configuration management for the ML-IDS pipeline
Supports JSON, YAML, and INI configuration formats with validation
"""

import os
import sys
import json
import logging
from typing import Dict, Any, Optional, List, Union
from pathlib import Path
from dataclasses import dataclass, asdict, field
import configparser
from copy import deepcopy

try:
    import yaml
    YAML_AVAILABLE = True
except ImportError:
    YAML_AVAILABLE = False
    print("PyYAML not available. Install with: pip install PyYAML")

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("Config_Manager")

@dataclass
class DPDKConfig:
    """
    DPDK configuration settings
    """
    enabled: bool = True
    eal_args: List[str] = field(default_factory=lambda: ["-l", "0-3", "-n", "4"])
    hugepage_size: str = "1G"
    hugepage_count: int = 8
    memory_channels: int = 4
    port_mask: str = "0x1"
    rx_descriptors: int = 1024
    tx_descriptors: int = 1024
    burst_size: int = 32
    mbuf_pool_size: int = 8192
    mbuf_cache_size: int = 256
    mbuf_data_room_size: int = 2048
    
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

@dataclass
class SuricataConfig:
    """
    Suricata configuration settings
    """
    enabled: bool = True
    config_file: str = "./configs/suricata.yaml"
    rules_dir: str = "./rules"
    log_dir: str = "./logs"
    interface: str = "eth0"
    capture_mode: str = "pcap"  # pcap, af-packet, netmap
    eve_log_types: List[str] = field(default_factory=lambda: ["alert", "flow", "stats"])
    flow_timeout: int = 300
    max_pending_packets: int = 65535
    detect_engine_profile: str = "medium"
    mpm_algo: str = "auto"
    sgh_mpm_context: str = "auto"
    
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

@dataclass
class KafkaConfig:
    """
    Kafka configuration settings
    """
    enabled: bool = True
    bootstrap_servers: List[str] = field(default_factory=lambda: ["localhost:9092"])
    topics: Dict[str, Dict[str, Any]] = field(default_factory=lambda: {
        "network_features": {"partitions": 3, "replication_factor": 1},
        "ml_predictions": {"partitions": 3, "replication_factor": 1},
        "security_alerts": {"partitions": 1, "replication_factor": 1}
    })
    producer_config: Dict[str, Any] = field(default_factory=lambda: {
        "acks": "1",
        "retries": 3,
        "batch_size": 16384,
        "linger_ms": 10,
        "buffer_memory": 33554432,
        "compression_type": "snappy"
    })
    consumer_config: Dict[str, Any] = field(default_factory=lambda: {
        "group_id": "ml_ids_pipeline",
        "auto_offset_reset": "latest",
        "enable_auto_commit": True,
        "auto_commit_interval_ms": 1000,
        "max_poll_records": 500
    })
    
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

@dataclass
class MLConfig:
    """
    Machine Learning configuration settings
    """
    enabled: bool = True
    model_path: str = "./models/random_forest_model.pkl"
    scaler_path: str = "./models/scaler.pkl"
    feature_columns_path: str = "./models/feature_columns.json"
    prediction_threshold: float = 0.5
    batch_size: int = 100
    max_batch_wait_ms: int = 1000
    model_reload_interval_hours: int = 24
    enable_feature_scaling: bool = True
    enable_anomaly_detection: bool = True
    anomaly_threshold: float = 0.95
    max_queue_size: int = 10000
    worker_threads: int = 4
    
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

@dataclass
class IDSConfig:
    """
    Intrusion Detection System configuration
    """
    enabled: bool = True
    alert_database_path: str = "./logs/alerts.db"
    threat_intel_update_interval_hours: int = 6
    max_alerts_per_minute: int = 1000
    alert_severity_thresholds: Dict[str, float] = field(default_factory=lambda: {
        "low": 0.3,
        "medium": 0.6,
        "high": 0.8,
        "critical": 0.95
    })
    incident_correlation_window_minutes: int = 5
    auto_response_enabled: bool = False
    notification_config: Dict[str, Any] = field(default_factory=lambda: {
        "email": {
            "enabled": False,
            "smtp_server": "localhost",
            "smtp_port": 587,
            "username": "",
            "password": "",
            "from_address": "ids@company.com",
            "to_addresses": []
        },
        "webhook": {
            "enabled": False,
            "url": "",
            "headers": {},
            "timeout_seconds": 30
        }
    })
    
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

@dataclass
class MonitoringConfig:
    """
    Performance monitoring configuration
    """
    enabled: bool = True
    monitoring_interval_seconds: float = 10.0
    database_path: str = "./logs/performance_metrics.db"
    log_dir: str = "./logs"
    enable_system_monitoring: bool = True
    enable_component_monitoring: bool = True
    enable_pipeline_monitoring: bool = True
    retention_days: int = 30
    alert_thresholds: Dict[str, float] = field(default_factory=lambda: {
        "cpu_percent": 80.0,
        "memory_percent": 85.0,
        "disk_percent": 90.0,
        "error_rate_percent": 5.0,
        "latency_ms": 1000.0
    })
    enable_benchmarking: bool = True
    benchmark_interval_hours: int = 24
    
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

@dataclass
class PipelineConfig:
    """
    Main pipeline configuration
    """
    # Component configurations
    dpdk: DPDKConfig = field(default_factory=DPDKConfig)
    suricata: SuricataConfig = field(default_factory=SuricataConfig)
    kafka: KafkaConfig = field(default_factory=KafkaConfig)
    ml: MLConfig = field(default_factory=MLConfig)
    ids: IDSConfig = field(default_factory=IDSConfig)
    monitoring: MonitoringConfig = field(default_factory=MonitoringConfig)
    
    # General pipeline settings
    pipeline_name: str = "ML-IDS-Pipeline"
    log_level: str = "INFO"
    log_file: str = "./logs/pipeline.log"
    pid_file: str = "./logs/pipeline.pid"
    
    # Queue configurations
    queue_sizes: Dict[str, int] = field(default_factory=lambda: {
        "packet_queue": 10000,
        "feature_queue": 5000,
        "prediction_queue": 2000,
        "alert_queue": 1000
    })
    
    # Worker thread configurations
    worker_threads: Dict[str, int] = field(default_factory=lambda: {
        "packet_processing": 4,
        "feature_extraction": 2,
        "ml_inference": 4,
        "alert_processing": 2
    })
    
    # Graceful shutdown timeout
    shutdown_timeout_seconds: int = 30
    
    # Development/testing settings
    enable_simulation: bool = False
    simulation_packet_rate: int = 1000
    simulation_duration_seconds: int = 300
    
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

class ConfigValidator:
    """
    Configuration validation utilities
    """
    
    @staticmethod
    def validate_dpdk_config(config: DPDKConfig) -> List[str]:
        """
        Validate DPDK configuration
        """
        errors = []
        
        if config.hugepage_count < 1:
            errors.append("DPDK hugepage_count must be at least 1")
        
        if config.memory_channels < 1 or config.memory_channels > 8:
            errors.append("DPDK memory_channels must be between 1 and 8")
        
        if config.burst_size < 1 or config.burst_size > 512:
            errors.append("DPDK burst_size must be between 1 and 512")
        
        if config.mbuf_pool_size < 1024:
            errors.append("DPDK mbuf_pool_size should be at least 1024")
        
        return errors
    
    @staticmethod
    def validate_kafka_config(config: KafkaConfig) -> List[str]:
        """
        Validate Kafka configuration
        """
        errors = []
        
        if not config.bootstrap_servers:
            errors.append("Kafka bootstrap_servers cannot be empty")
        
        for server in config.bootstrap_servers:
            if ":" not in server:
                errors.append(f"Invalid Kafka server format: {server}")
        
        if not config.topics:
            errors.append("Kafka topics configuration cannot be empty")
        
        return errors
    
    @staticmethod
    def validate_ml_config(config: MLConfig) -> List[str]:
        """
        Validate ML configuration
        """
        errors = []
        
        if not os.path.exists(config.model_path):
            errors.append(f"ML model file not found: {config.model_path}")
        
        if config.prediction_threshold < 0 or config.prediction_threshold > 1:
            errors.append("ML prediction_threshold must be between 0 and 1")
        
        if config.batch_size < 1:
            errors.append("ML batch_size must be at least 1")
        
        if config.worker_threads < 1:
            errors.append("ML worker_threads must be at least 1")
        
        return errors
    
    @staticmethod
    def validate_pipeline_config(config: PipelineConfig) -> List[str]:
        """
        Validate complete pipeline configuration
        """
        errors = []
        
        # Validate individual components
        errors.extend(ConfigValidator.validate_dpdk_config(config.dpdk))
        errors.extend(ConfigValidator.validate_kafka_config(config.kafka))
        errors.extend(ConfigValidator.validate_ml_config(config.ml))
        
        # Validate log level
        valid_log_levels = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
        if config.log_level not in valid_log_levels:
            errors.append(f"Invalid log_level: {config.log_level}. Must be one of {valid_log_levels}")
        
        # Validate queue sizes
        for queue_name, size in config.queue_sizes.items():
            if size < 100:
                errors.append(f"Queue size for {queue_name} should be at least 100")
        
        # Validate worker threads
        for component, threads in config.worker_threads.items():
            if threads < 1:
                errors.append(f"Worker threads for {component} must be at least 1")
        
        return errors

class ConfigManager:
    """
    Configuration management system
    """
    
    def __init__(self, config_dir: str = "./configs"):
        self.config_dir = Path(config_dir)
        self.config_dir.mkdir(exist_ok=True)
        
        self.config_cache = {}
        self.validator = ConfigValidator()
        
        logger.info(f"Configuration manager initialized with directory: {config_dir}")
    
    def create_default_config(self, config_file: str = "pipeline_config.json") -> bool:
        """
        Create default configuration file
        """
        try:
            config = PipelineConfig()
            config_path = self.config_dir / config_file
            
            if config_file.endswith('.json'):
                with open(config_path, 'w') as f:
                    json.dump(config.to_dict(), f, indent=2)
            
            elif config_file.endswith('.yaml') or config_file.endswith('.yml'):
                if not YAML_AVAILABLE:
                    logger.error("PyYAML not available for YAML configuration")
                    return False
                
                with open(config_path, 'w') as f:
                    yaml.dump(config.to_dict(), f, default_flow_style=False, indent=2)
            
            elif config_file.endswith('.ini'):
                self._write_ini_config(config_path, config)
            
            else:
                logger.error(f"Unsupported configuration file format: {config_file}")
                return False
            
            logger.info(f"Default configuration created: {config_path}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to create default configuration: {e}")
            return False
    
    def load_config(self, config_file: str) -> Optional[PipelineConfig]:
        """
        Load configuration from file
        """
        try:
            config_path = self.config_dir / config_file
            
            if not config_path.exists():
                logger.error(f"Configuration file not found: {config_path}")
                return None
            
            # Check cache
            cache_key = str(config_path)
            if cache_key in self.config_cache:
                mtime = config_path.stat().st_mtime
                if self.config_cache[cache_key]['mtime'] == mtime:
                    return self.config_cache[cache_key]['config']
            
            # Load configuration
            config_data = None
            
            if config_file.endswith('.json'):
                with open(config_path, 'r') as f:
                    config_data = json.load(f)
            
            elif config_file.endswith('.yaml') or config_file.endswith('.yml'):
                if not YAML_AVAILABLE:
                    logger.error("PyYAML not available for YAML configuration")
                    return None
                
                with open(config_path, 'r') as f:
                    config_data = yaml.safe_load(f)
            
            elif config_file.endswith('.ini'):
                config_data = self._read_ini_config(config_path)
            
            else:
                logger.error(f"Unsupported configuration file format: {config_file}")
                return None
            
            if config_data is None:
                logger.error(f"Failed to load configuration data from: {config_path}")
                return None
            
            # Convert to PipelineConfig object
            config = self._dict_to_config(config_data)
            
            if config is None:
                logger.error(f"Failed to parse configuration: {config_path}")
                return None
            
            # Validate configuration
            validation_errors = self.validator.validate_pipeline_config(config)
            if validation_errors:
                logger.warning(f"Configuration validation warnings for {config_path}:")
                for error in validation_errors:
                    logger.warning(f"  - {error}")
            
            # Cache configuration
            self.config_cache[cache_key] = {
                'config': config,
                'mtime': config_path.stat().st_mtime
            }
            
            logger.info(f"Configuration loaded successfully: {config_path}")
            return config
            
        except Exception as e:
            logger.error(f"Failed to load configuration: {e}")
            return None
    
    def save_config(self, config: PipelineConfig, config_file: str) -> bool:
        """
        Save configuration to file
        """
        try:
            config_path = self.config_dir / config_file
            
            # Validate before saving
            validation_errors = self.validator.validate_pipeline_config(config)
            if validation_errors:
                logger.error(f"Configuration validation failed:")
                for error in validation_errors:
                    logger.error(f"  - {error}")
                return False
            
            # Create backup if file exists
            if config_path.exists():
                backup_path = config_path.with_suffix(config_path.suffix + '.backup')
                config_path.rename(backup_path)
                logger.info(f"Created backup: {backup_path}")
            
            # Save configuration
            if config_file.endswith('.json'):
                with open(config_path, 'w') as f:
                    json.dump(config.to_dict(), f, indent=2)
            
            elif config_file.endswith('.yaml') or config_file.endswith('.yml'):
                if not YAML_AVAILABLE:
                    logger.error("PyYAML not available for YAML configuration")
                    return False
                
                with open(config_path, 'w') as f:
                    yaml.dump(config.to_dict(), f, default_flow_style=False, indent=2)
            
            elif config_file.endswith('.ini'):
                self._write_ini_config(config_path, config)
            
            else:
                logger.error(f"Unsupported configuration file format: {config_file}")
                return False
            
            # Update cache
            cache_key = str(config_path)
            self.config_cache[cache_key] = {
                'config': config,
                'mtime': config_path.stat().st_mtime
            }
            
            logger.info(f"Configuration saved successfully: {config_path}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to save configuration: {e}")
            return False
    
    def _dict_to_config(self, config_data: Dict[str, Any]) -> Optional[PipelineConfig]:
        """
        Convert dictionary to PipelineConfig object
        """
        try:
            # Create component configs
            dpdk_config = DPDKConfig(**config_data.get('dpdk', {}))
            suricata_config = SuricataConfig(**config_data.get('suricata', {}))
            kafka_config = KafkaConfig(**config_data.get('kafka', {}))
            ml_config = MLConfig(**config_data.get('ml', {}))
            ids_config = IDSConfig(**config_data.get('ids', {}))
            monitoring_config = MonitoringConfig(**config_data.get('monitoring', {}))
            
            # Create main config
            pipeline_data = {k: v for k, v in config_data.items() 
                           if k not in ['dpdk', 'suricata', 'kafka', 'ml', 'ids', 'monitoring']}
            
            config = PipelineConfig(
                dpdk=dpdk_config,
                suricata=suricata_config,
                kafka=kafka_config,
                ml=ml_config,
                ids=ids_config,
                monitoring=monitoring_config,
                **pipeline_data
            )
            
            return config
            
        except Exception as e:
            logger.error(f"Failed to convert dictionary to config: {e}")
            return None
    
    def _read_ini_config(self, config_path: Path) -> Optional[Dict[str, Any]]:
        """
        Read INI configuration file
        """
        try:
            parser = configparser.ConfigParser()
            parser.read(config_path)
            
            config_data = {}
            
            for section_name in parser.sections():
                section_data = {}
                
                for key, value in parser[section_name].items():
                    # Try to parse as JSON for complex values
                    try:
                        section_data[key] = json.loads(value)
                    except json.JSONDecodeError:
                        # Handle simple types
                        if value.lower() in ['true', 'false']:
                            section_data[key] = value.lower() == 'true'
                        elif value.isdigit():
                            section_data[key] = int(value)
                        elif '.' in value and value.replace('.', '').isdigit():
                            section_data[key] = float(value)
                        else:
                            section_data[key] = value
                
                config_data[section_name] = section_data
            
            return config_data
            
        except Exception as e:
            logger.error(f"Failed to read INI configuration: {e}")
            return None
    
    def _write_ini_config(self, config_path: Path, config: PipelineConfig):
        """
        Write INI configuration file
        """
        parser = configparser.ConfigParser()
        config_dict = config.to_dict()
        
        for section_name, section_data in config_dict.items():
            if isinstance(section_data, dict):
                parser[section_name] = {}
                for key, value in section_data.items():
                    if isinstance(value, (dict, list)):
                        parser[section_name][key] = json.dumps(value)
                    else:
                        parser[section_name][key] = str(value)
        
        with open(config_path, 'w') as f:
            parser.write(f)
    
    def get_environment_config(self, prefix: str = "MLIDS_") -> Dict[str, Any]:
        """
        Get configuration from environment variables
        """
        env_config = {}
        
        for key, value in os.environ.items():
            if key.startswith(prefix):
                config_key = key[len(prefix):].lower()
                
                # Try to parse as JSON
                try:
                    env_config[config_key] = json.loads(value)
                except json.JSONDecodeError:
                    # Handle simple types
                    if value.lower() in ['true', 'false']:
                        env_config[config_key] = value.lower() == 'true'
                    elif value.isdigit():
                        env_config[config_key] = int(value)
                    elif '.' in value and value.replace('.', '').isdigit():
                        env_config[config_key] = float(value)
                    else:
                        env_config[config_key] = value
        
        return env_config
    
    def merge_configs(self, base_config: PipelineConfig, 
                     override_config: Dict[str, Any]) -> PipelineConfig:
        """
        Merge configuration with overrides
        """
        try:
            # Convert base config to dict
            base_dict = base_config.to_dict()
            
            # Deep merge override config
            merged_dict = self._deep_merge(base_dict, override_config)
            
            # Convert back to PipelineConfig
            return self._dict_to_config(merged_dict)
            
        except Exception as e:
            logger.error(f"Failed to merge configurations: {e}")
            return base_config
    
    def _deep_merge(self, base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
        """
        Deep merge two dictionaries
        """
        result = deepcopy(base)
        
        for key, value in override.items():
            if key in result and isinstance(result[key], dict) and isinstance(value, dict):
                result[key] = self._deep_merge(result[key], value)
            else:
                result[key] = value
        
        return result
    
    def list_configs(self) -> List[str]:
        """
        List available configuration files
        """
        try:
            config_files = []
            
            for file_path in self.config_dir.iterdir():
                if file_path.is_file() and file_path.suffix in ['.json', '.yaml', '.yml', '.ini']:
                    config_files.append(file_path.name)
            
            return sorted(config_files)
            
        except Exception as e:
            logger.error(f"Failed to list configurations: {e}")
            return []
    
    def validate_config_file(self, config_file: str) -> List[str]:
        """
        Validate configuration file and return errors
        """
        config = self.load_config(config_file)
        
        if config is None:
            return ["Failed to load configuration file"]
        
        return self.validator.validate_pipeline_config(config)
    
    def clear_cache(self):
        """
        Clear configuration cache
        """
        self.config_cache.clear()
        logger.info("Configuration cache cleared")


if __name__ == "__main__":
    # Example usage
    import argparse
    
    parser = argparse.ArgumentParser(description="ML-IDS Configuration Manager")
    parser.add_argument("--create-default", action="store_true", help="Create default configuration")
    parser.add_argument("--config-file", default="pipeline_config.json", help="Configuration file name")
    parser.add_argument("--config-dir", default="./configs", help="Configuration directory")
    parser.add_argument("--validate", action="store_true", help="Validate configuration")
    parser.add_argument("--list", action="store_true", help="List available configurations")
    
    args = parser.parse_args()
    
    # Initialize config manager
    config_manager = ConfigManager(args.config_dir)
    
    if args.create_default:
        print(f"Creating default configuration: {args.config_file}")
        if config_manager.create_default_config(args.config_file):
            print("Default configuration created successfully")
        else:
            print("Failed to create default configuration")
            sys.exit(1)
    
    elif args.validate:
        print(f"Validating configuration: {args.config_file}")
        errors = config_manager.validate_config_file(args.config_file)
        
        if errors:
            print("Configuration validation errors:")
            for error in errors:
                print(f"  - {error}")
            sys.exit(1)
        else:
            print("Configuration is valid")
    
    elif args.list:
        print("Available configuration files:")
        configs = config_manager.list_configs()
        
        if configs:
            for config in configs:
                print(f"  - {config}")
        else:
            print("  No configuration files found")
    
    else:
        print("Use --help for available options")