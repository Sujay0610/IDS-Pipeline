#!/usr/bin/env python3
"""
ML-IDS Pipeline Deployment Script
Provides automated deployment, setup, and management of the ML-IDS pipeline
Supports development, testing, and production environments
"""

import os
import sys
import json
import time
import logging
import argparse
import subprocess
import threading
import signal
from typing import Dict, List, Any, Optional
from pathlib import Path
from datetime import datetime
import shutil
import platform

# Import pipeline components
try:
    from config_manager import ConfigManager, PipelineConfig
    from pipeline_orchestrator import PipelineOrchestrator
    from performance_monitor import PerformanceMonitor
    from suricata_processor import SuricataRealTimeProcessor
    from ml_inference_engine import MLInferenceEngine
    from intrusion_detection_system import IntrusionDetectionSystem
    from kafka_streaming import KafkaStreaming
except ImportError as e:
    print(f"Failed to import pipeline components: {e}")
    print("Make sure all pipeline modules are in the same directory")
    sys.exit(1)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger("ML_IDS_Deploy")

class SystemChecker:
    """
    System requirements and dependency checker
    """
    
    def __init__(self):
        self.os_type = platform.system().lower()
        self.python_version = sys.version_info
        
    def check_python_version(self) -> bool:
        """
        Check Python version requirements
        """
        if self.python_version < (3, 8):
            logger.error(f"Python 3.8+ required, found {self.python_version.major}.{self.python_version.minor}")
            return False
        
        logger.info(f"Python version check passed: {self.python_version.major}.{self.python_version.minor}")
        return True
    
    def check_dependencies(self) -> Dict[str, bool]:
        """
        Check required Python dependencies
        """
        required_packages = [
            'numpy', 'pandas', 'scikit-learn', 'kafka-python',
            'psutil', 'sqlite3', 'threading', 'queue',
            'dataclasses', 'pathlib', 'configparser'
        ]
        
        optional_packages = [
            'matplotlib', 'yaml', 'dpdk', 'suricata'
        ]
        
        results = {}
        
        # Check required packages
        for package in required_packages:
            try:
                if package == 'sqlite3':
                    import sqlite3
                elif package == 'threading':
                    import threading
                elif package == 'queue':
                    import queue
                elif package == 'dataclasses':
                    import dataclasses
                elif package == 'pathlib':
                    import pathlib
                elif package == 'configparser':
                    import configparser
                else:
                    __import__(package.replace('-', '_'))
                
                results[package] = True
                logger.info(f"✓ {package} available")
                
            except ImportError:
                results[package] = False
                logger.error(f"✗ {package} not available")
        
        # Check optional packages
        for package in optional_packages:
            try:
                if package == 'yaml':
                    import yaml
                elif package == 'matplotlib':
                    import matplotlib
                else:
                    __import__(package.replace('-', '_'))
                
                results[package] = True
                logger.info(f"✓ {package} available (optional)")
                
            except ImportError:
                results[package] = False
                logger.warning(f"⚠ {package} not available (optional)")
        
        return results
    
    def check_system_resources(self) -> Dict[str, Any]:
        """
        Check system resources
        """
        try:
            import psutil
            
            # CPU information
            cpu_count = psutil.cpu_count()
            cpu_freq = psutil.cpu_freq()
            
            # Memory information
            memory = psutil.virtual_memory()
            memory_gb = memory.total / (1024**3)
            
            # Disk information
            disk = psutil.disk_usage('/')
            disk_gb = disk.total / (1024**3)
            
            resources = {
                'cpu_cores': cpu_count,
                'cpu_frequency_mhz': cpu_freq.max if cpu_freq else 0,
                'memory_gb': memory_gb,
                'disk_gb': disk_gb,
                'memory_available_gb': memory.available / (1024**3)
            }
            
            # Check minimum requirements
            requirements_met = {
                'cpu_cores': cpu_count >= 4,
                'memory_gb': memory_gb >= 8,
                'disk_gb': disk_gb >= 50
            }
            
            logger.info(f"System resources: {cpu_count} cores, {memory_gb:.1f}GB RAM, {disk_gb:.1f}GB disk")
            
            if not all(requirements_met.values()):
                logger.warning("System may not meet minimum requirements for optimal performance")
                if not requirements_met['cpu_cores']:
                    logger.warning("Recommended: 4+ CPU cores")
                if not requirements_met['memory_gb']:
                    logger.warning("Recommended: 8+ GB RAM")
                if not requirements_met['disk_gb']:
                    logger.warning("Recommended: 50+ GB disk space")
            
            resources['requirements_met'] = requirements_met
            return resources
            
        except Exception as e:
            logger.error(f"Failed to check system resources: {e}")
            return {}
    
    def check_network_interfaces(self) -> List[str]:
        """
        Check available network interfaces
        """
        try:
            import psutil
            
            interfaces = list(psutil.net_if_addrs().keys())
            logger.info(f"Available network interfaces: {', '.join(interfaces)}")
            
            return interfaces
            
        except Exception as e:
            logger.error(f"Failed to check network interfaces: {e}")
            return []
    
    def check_dpdk_support(self) -> bool:
        """
        Check DPDK support and requirements
        """
        try:
            # Check for hugepages support
            hugepages_supported = False
            
            if self.os_type == 'linux':
                # Check /proc/meminfo for hugepages
                try:
                    with open('/proc/meminfo', 'r') as f:
                        meminfo = f.read()
                        if 'HugePages_Total' in meminfo:
                            hugepages_supported = True
                except FileNotFoundError:
                    pass
            
            # Check for DPDK installation
            dpdk_available = False
            try:
                result = subprocess.run(['dpdk-testpmd', '--help'], 
                                      capture_output=True, timeout=5)
                if result.returncode == 0:
                    dpdk_available = True
            except (subprocess.TimeoutExpired, FileNotFoundError):
                pass
            
            if hugepages_supported:
                logger.info("✓ Hugepages support detected")
            else:
                logger.warning("⚠ Hugepages support not detected")
            
            if dpdk_available:
                logger.info("✓ DPDK installation detected")
            else:
                logger.warning("⚠ DPDK installation not detected")
            
            return hugepages_supported and dpdk_available
            
        except Exception as e:
            logger.error(f"Failed to check DPDK support: {e}")
            return False
    
    def check_suricata_installation(self) -> bool:
        """
        Check Suricata installation
        """
        try:
            result = subprocess.run(['suricata', '--version'], 
                                  capture_output=True, timeout=5)
            
            if result.returncode == 0:
                version_output = result.stdout.decode().strip()
                logger.info(f"✓ Suricata detected: {version_output}")
                return True
            else:
                logger.warning("⚠ Suricata not detected")
                return False
                
        except (subprocess.TimeoutExpired, FileNotFoundError):
            logger.warning("⚠ Suricata not detected")
            return False
    
    def check_kafka_installation(self) -> bool:
        """
        Check Kafka installation
        """
        try:
            # Check for Kafka installation
            kafka_paths = [
                '/opt/kafka',
                '/usr/local/kafka',
                os.path.expanduser('~/kafka')
            ]
            
            kafka_found = False
            for path in kafka_paths:
                if os.path.exists(path):
                    logger.info(f"✓ Kafka installation detected: {path}")
                    kafka_found = True
                    break
            
            if not kafka_found:
                # Try to find kafka-server-start script
                try:
                    result = subprocess.run(['which', 'kafka-server-start.sh'], 
                                          capture_output=True, timeout=5)
                    if result.returncode == 0:
                        kafka_path = result.stdout.decode().strip()
                        logger.info(f"✓ Kafka scripts detected: {kafka_path}")
                        kafka_found = True
                except (subprocess.TimeoutExpired, FileNotFoundError):
                    pass
            
            if not kafka_found:
                logger.warning("⚠ Kafka installation not detected")
            
            return kafka_found
            
        except Exception as e:
            logger.error(f"Failed to check Kafka installation: {e}")
            return False
    
    def run_full_check(self) -> Dict[str, Any]:
        """
        Run complete system check
        """
        logger.info("Running system compatibility check...")
        
        results = {
            'python_version': self.check_python_version(),
            'dependencies': self.check_dependencies(),
            'system_resources': self.check_system_resources(),
            'network_interfaces': self.check_network_interfaces(),
            'dpdk_support': self.check_dpdk_support(),
            'suricata_available': self.check_suricata_installation(),
            'kafka_available': self.check_kafka_installation()
        }
        
        # Overall compatibility score
        required_checks = ['python_version']
        required_deps = ['numpy', 'pandas', 'scikit-learn', 'kafka-python', 'psutil']
        
        compatibility_score = 0
        total_checks = len(required_checks) + len(required_deps) + 3  # +3 for optional components
        
        # Required checks
        for check in required_checks:
            if results[check]:
                compatibility_score += 1
        
        # Required dependencies
        for dep in required_deps:
            if results['dependencies'].get(dep, False):
                compatibility_score += 1
        
        # Optional components
        if results['dpdk_support']:
            compatibility_score += 1
        if results['suricata_available']:
            compatibility_score += 1
        if results['kafka_available']:
            compatibility_score += 1
        
        results['compatibility_score'] = compatibility_score / total_checks
        results['ready_for_deployment'] = compatibility_score >= (len(required_checks) + len(required_deps))
        
        logger.info(f"System compatibility: {compatibility_score}/{total_checks} ({results['compatibility_score']:.1%})")
        
        return results

class DirectoryManager:
    """
    Manages directory structure and file setup
    """
    
    def __init__(self, base_dir: str):
        self.base_dir = Path(base_dir)
        
    def create_directory_structure(self) -> bool:
        """
        Create required directory structure
        """
        try:
            directories = [
                'configs',
                'logs',
                'models',
                'rules',
                'data',
                'scripts',
                'temp',
                'backups'
            ]
            
            for directory in directories:
                dir_path = self.base_dir / directory
                dir_path.mkdir(parents=True, exist_ok=True)
                logger.info(f"Created directory: {dir_path}")
            
            # Create subdirectories
            (self.base_dir / 'logs' / 'suricata').mkdir(exist_ok=True)
            (self.base_dir / 'logs' / 'kafka').mkdir(exist_ok=True)
            (self.base_dir / 'logs' / 'pipeline').mkdir(exist_ok=True)
            
            (self.base_dir / 'configs' / 'suricata').mkdir(exist_ok=True)
            (self.base_dir / 'configs' / 'kafka').mkdir(exist_ok=True)
            
            logger.info("Directory structure created successfully")
            return True
            
        except Exception as e:
            logger.error(f"Failed to create directory structure: {e}")
            return False
    
    def setup_configuration_files(self, config_manager: ConfigManager) -> bool:
        """
        Setup default configuration files
        """
        try:
            # Create default pipeline configuration
            if not config_manager.create_default_config('pipeline_config.json'):
                logger.error("Failed to create default pipeline configuration")
                return False
            
            # Create environment-specific configurations
            environments = ['development', 'testing', 'production']
            
            for env in environments:
                config_file = f'pipeline_config_{env}.json'
                
                # Load default config and modify for environment
                default_config = config_manager.load_config('pipeline_config.json')
                if default_config:
                    # Modify config for environment
                    if env == 'development':
                        default_config.log_level = 'DEBUG'
                        default_config.enable_simulation = True
                        default_config.monitoring.monitoring_interval_seconds = 5.0
                    elif env == 'testing':
                        default_config.log_level = 'INFO'
                        default_config.enable_simulation = True
                        default_config.simulation_duration_seconds = 60
                    elif env == 'production':
                        default_config.log_level = 'WARNING'
                        default_config.enable_simulation = False
                        default_config.monitoring.retention_days = 90
                    
                    config_manager.save_config(default_config, config_file)
                    logger.info(f"Created {env} configuration: {config_file}")
            
            return True
            
        except Exception as e:
            logger.error(f"Failed to setup configuration files: {e}")
            return False
    
    def create_startup_scripts(self) -> bool:
        """
        Create startup and management scripts
        """
        try:
            scripts_dir = self.base_dir / 'scripts'
            
            # Create start script
            start_script = scripts_dir / 'start_pipeline.py'
            with open(start_script, 'w') as f:
                f.write(self._get_start_script_content())
            
            # Create stop script
            stop_script = scripts_dir / 'stop_pipeline.py'
            with open(stop_script, 'w') as f:
                f.write(self._get_stop_script_content())
            
            # Create status script
            status_script = scripts_dir / 'status_pipeline.py'
            with open(status_script, 'w') as f:
                f.write(self._get_status_script_content())
            
            # Create benchmark script
            benchmark_script = scripts_dir / 'benchmark_pipeline.py'
            with open(benchmark_script, 'w') as f:
                f.write(self._get_benchmark_script_content())
            
            # Make scripts executable (Unix-like systems)
            if platform.system() != 'Windows':
                for script in [start_script, stop_script, status_script, benchmark_script]:
                    os.chmod(script, 0o755)
            
            logger.info("Startup scripts created successfully")
            return True
            
        except Exception as e:
            logger.error(f"Failed to create startup scripts: {e}")
            return False
    
    def _get_start_script_content(self) -> str:
        """
        Get start script content
        """
        return '''#!/usr/bin/env python3
"""
ML-IDS Pipeline Startup Script
"""

import sys
import os
import argparse
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from config_manager import ConfigManager
from pipeline_orchestrator import PipelineOrchestrator
from performance_monitor import PerformanceMonitor

def main():
    parser = argparse.ArgumentParser(description="Start ML-IDS Pipeline")
    parser.add_argument("--config", default="pipeline_config.json", help="Configuration file")
    parser.add_argument("--environment", choices=["development", "testing", "production"], 
                       help="Environment-specific configuration")
    parser.add_argument("--simulate", action="store_true", help="Enable traffic simulation")
    parser.add_argument("--monitor", action="store_true", help="Enable performance monitoring")
    
    args = parser.parse_args()
    
    # Determine config file
    config_file = args.config
    if args.environment:
        config_file = f"pipeline_config_{args.environment}.json"
    
    # Load configuration
    config_manager = ConfigManager()
    config = config_manager.load_config(config_file)
    
    if not config:
        print(f"Failed to load configuration: {config_file}")
        sys.exit(1)
    
    # Override simulation setting
    if args.simulate:
        config.enable_simulation = True
    
    # Start pipeline
    orchestrator = PipelineOrchestrator(config)
    
    # Start monitoring if requested
    monitor = None
    if args.monitor:
        monitor = PerformanceMonitor()
        monitor.start_monitoring()
    
    try:
        print(f"Starting ML-IDS Pipeline with configuration: {config_file}")
        orchestrator.start()
        
        # Keep running
        orchestrator.wait_for_shutdown()
        
    except KeyboardInterrupt:
        print("\nShutting down pipeline...")
    finally:
        orchestrator.stop()
        if monitor:
            monitor.stop_monitoring()
        print("Pipeline stopped")

if __name__ == "__main__":
    main()
'''
    
    def _get_stop_script_content(self) -> str:
        """
        Get stop script content
        """
        return '''#!/usr/bin/env python3
"""
ML-IDS Pipeline Stop Script
"""

import os
import sys
import signal
from pathlib import Path

def main():
    # Look for PID file
    pid_file = Path("./logs/pipeline.pid")
    
    if not pid_file.exists():
        print("Pipeline PID file not found. Pipeline may not be running.")
        return
    
    try:
        with open(pid_file, 'r') as f:
            pid = int(f.read().strip())
        
        print(f"Stopping pipeline process (PID: {pid})...")
        
        # Send SIGTERM signal
        os.kill(pid, signal.SIGTERM)
        
        # Wait a moment and check if process is still running
        import time
        time.sleep(2)
        
        try:
            os.kill(pid, 0)  # Check if process exists
            print("Process still running, sending SIGKILL...")
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            print("Pipeline stopped successfully")
        
        # Remove PID file
        pid_file.unlink()
        
    except Exception as e:
        print(f"Error stopping pipeline: {e}")

if __name__ == "__main__":
    main()
'''
    
    def _get_status_script_content(self) -> str:
        """
        Get status script content
        """
        return '''#!/usr/bin/env python3
"""
ML-IDS Pipeline Status Script
"""

import os
import sys
import json
from pathlib import Path
from datetime import datetime

def main():
    print("ML-IDS Pipeline Status")
    print("=" * 50)
    
    # Check PID file
    pid_file = Path("./logs/pipeline.pid")
    
    if pid_file.exists():
        try:
            with open(pid_file, 'r') as f:
                pid = int(f.read().strip())
            
            # Check if process is running
            try:
                os.kill(pid, 0)
                print(f"Status: RUNNING (PID: {pid})")
                
                # Get process info
                try:
                    import psutil
                    process = psutil.Process(pid)
                    print(f"Started: {datetime.fromtimestamp(process.create_time())}")
                    print(f"CPU: {process.cpu_percent():.1f}%")
                    print(f"Memory: {process.memory_info().rss / 1024 / 1024:.1f} MB")
                except ImportError:
                    pass
                
            except ProcessLookupError:
                print("Status: STOPPED (PID file exists but process not found)")
                pid_file.unlink()  # Clean up stale PID file
                
        except Exception as e:
            print(f"Status: UNKNOWN (Error reading PID file: {e})")
    else:
        print("Status: STOPPED")
    
    # Check log files
    log_dir = Path("./logs")
    if log_dir.exists():
        print("\nLog Files:")
        for log_file in log_dir.glob("*.log"):
            size = log_file.stat().st_size
            modified = datetime.fromtimestamp(log_file.stat().st_mtime)
            print(f"  {log_file.name}: {size} bytes, modified {modified}")
    
    # Check configuration
    config_dir = Path("./configs")
    if config_dir.exists():
        print("\nConfiguration Files:")
        for config_file in config_dir.glob("*.json"):
            print(f"  {config_file.name}")
    
    # Check database files
    db_files = list(Path("./logs").glob("*.db")) if Path("./logs").exists() else []
    if db_files:
        print("\nDatabase Files:")
        for db_file in db_files:
            size = db_file.stat().st_size
            print(f"  {db_file.name}: {size} bytes")

if __name__ == "__main__":
    main()
'''
    
    def _get_benchmark_script_content(self) -> str:
        """
        Get benchmark script content
        """
        return '''#!/usr/bin/env python3
"""
ML-IDS Pipeline Benchmark Script
"""

import sys
import argparse
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from config_manager import ConfigManager
from performance_monitor import PerformanceMonitor

def main():
    parser = argparse.ArgumentParser(description="Benchmark ML-IDS Pipeline")
    parser.add_argument("--type", choices=["throughput", "stress"], default="throughput",
                       help="Benchmark type")
    parser.add_argument("--duration", type=int, default=60, help="Test duration in seconds")
    parser.add_argument("--rates", nargs="+", type=int, default=[100, 500, 1000],
                       help="Packet rates to test (for throughput benchmark)")
    parser.add_argument("--max-rate", type=int, default=10000,
                       help="Maximum packet rate (for stress test)")
    parser.add_argument("--output", help="Output file for results")
    
    args = parser.parse_args()
    
    # Initialize performance monitor
    monitor = PerformanceMonitor()
    
    print(f"Running {args.type} benchmark...")
    
    try:
        if args.type == "throughput":
            result = monitor.run_benchmark(
                "throughput",
                duration=args.duration,
                packet_rates=args.rates
            )
        else:  # stress test
            result = monitor.run_benchmark(
                "stress",
                max_packet_rate=args.max_rate,
                duration=args.duration
            )
        
        if result:
            print(f"\nBenchmark Results:")
            print(f"Test: {result.test_name}")
            print(f"Duration: {result.duration_seconds:.1f}s")
            print(f"Avg Throughput: {result.avg_throughput_pps:.1f} pps")
            print(f"Avg Latency: {result.avg_latency_ms:.1f} ms")
            print(f"Max CPU: {result.max_cpu_percent:.1f}%")
            print(f"Avg Memory: {result.avg_memory_mb:.1f} MB")
            print(f"Error Rate: {result.error_rate_percent:.2f}%")
            
            if args.output:
                import json
                with open(args.output, 'w') as f:
                    json.dump(result.to_dict(), f, indent=2)
                print(f"\nResults saved to: {args.output}")
        else:
            print("Benchmark failed")
            sys.exit(1)
            
    except Exception as e:
        print(f"Benchmark error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
'''

class ServiceManager:
    """
    Manages external services (Kafka, Suricata, etc.)
    """
    
    def __init__(self, base_dir: str):
        self.base_dir = Path(base_dir)
        self.services = {}
    
    def setup_kafka(self) -> bool:
        """
        Setup Kafka service
        """
        try:
            # Create Kafka configuration
            kafka_config_dir = self.base_dir / 'configs' / 'kafka'
            
            # Server properties
            server_props = kafka_config_dir / 'server.properties'
            with open(server_props, 'w') as f:
                f.write(self._get_kafka_server_config())
            
            # Consumer properties
            consumer_props = kafka_config_dir / 'consumer.properties'
            with open(consumer_props, 'w') as f:
                f.write(self._get_kafka_consumer_config())
            
            # Producer properties
            producer_props = kafka_config_dir / 'producer.properties'
            with open(producer_props, 'w') as f:
                f.write(self._get_kafka_producer_config())
            
            logger.info("Kafka configuration created")
            return True
            
        except Exception as e:
            logger.error(f"Failed to setup Kafka: {e}")
            return False
    
    def _get_kafka_server_config(self) -> str:
        """
        Get Kafka server configuration
        """
        return '''# Kafka Server Configuration for ML-IDS Pipeline

# Broker ID
broker.id=0

# Network settings
listeners=PLAINTEXT://localhost:9092
advertised.listeners=PLAINTEXT://localhost:9092

# Log settings
log.dirs=./logs/kafka
num.network.threads=3
num.io.threads=8
socket.send.buffer.bytes=102400
socket.receive.buffer.bytes=102400
socket.request.max.bytes=104857600

# Log retention
log.retention.hours=168
log.segment.bytes=1073741824
log.retention.check.interval.ms=300000

# Zookeeper
zookeeper.connect=localhost:2181
zookeeper.connection.timeout.ms=18000

# Performance tuning
num.partitions=3
default.replication.factor=1
min.insync.replicas=1

# Compression
compression.type=snappy
'''
    
    def _get_kafka_consumer_config(self) -> str:
        """
        Get Kafka consumer configuration
        """
        return '''# Kafka Consumer Configuration for ML-IDS Pipeline

# Bootstrap servers
bootstrap.servers=localhost:9092

# Consumer group
group.id=ml_ids_pipeline

# Offset management
auto.offset.reset=latest
enable.auto.commit=true
auto.commit.interval.ms=1000

# Performance
max.poll.records=500
fetch.min.bytes=1
fetch.max.wait.ms=500

# Serialization
key.deserializer=org.apache.kafka.common.serialization.StringDeserializer
value.deserializer=org.apache.kafka.common.serialization.StringDeserializer
'''
    
    def _get_kafka_producer_config(self) -> str:
        """
        Get Kafka producer configuration
        """
        return '''# Kafka Producer Configuration for ML-IDS Pipeline

# Bootstrap servers
bootstrap.servers=localhost:9092

# Reliability
acks=1
retries=3
max.in.flight.requests.per.connection=5

# Performance
batch.size=16384
linger.ms=10
buffer.memory=33554432
compression.type=snappy

# Serialization
key.serializer=org.apache.kafka.common.serialization.StringSerializer
value.serializer=org.apache.kafka.common.serialization.StringSerializer
'''
    
    def setup_suricata(self) -> bool:
        """
        Setup Suricata configuration
        """
        try:
            suricata_config_dir = self.base_dir / 'configs' / 'suricata'
            
            # Main Suricata configuration
            suricata_yaml = suricata_config_dir / 'suricata.yaml'
            with open(suricata_yaml, 'w') as f:
                f.write(self._get_suricata_config())
            
            logger.info("Suricata configuration created")
            return True
            
        except Exception as e:
            logger.error(f"Failed to setup Suricata: {e}")
            return False
    
    def _get_suricata_config(self) -> str:
        """
        Get Suricata configuration
        """
        return '''# Suricata Configuration for ML-IDS Pipeline

# Global settings
max-pending-packets: 65535
default-packet-size: 1514

# Logging
default-log-dir: ./logs/suricata

# Output configuration
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert:
            payload: yes
            payload-buffer-size: 4kb
            payload-printable: yes
            packet: yes
            metadata: yes
        - flow:
            enabled: yes
        - stats:
            totals: yes
            threads: yes
            deltas: yes

# Detection engine
detect-engine:
  - profile: medium
  - custom-values:
      toclient-groups: 3
      toserver-groups: 25
  - sgh-mpm-context: auto
  - inspection-recursion-limit: 3000

# Threading
threading:
  set-cpu-affinity: no
  cpu-affinity:
    - management-cpu-set:
        cpu: [ 0 ]
    - receive-cpu-set:
        cpu: [ 0 ]
    - worker-cpu-set:
        cpu: [ "all" ]
  detect-thread-ratio: 1.0

# Capture settings
af-packet:
  - interface: eth0
    threads: auto
    cluster-id: 99
    cluster-type: cluster_flow
    defrag: yes
    use-mmap: yes
    tpacket-v3: yes
    ring-size: 2048
    block-size: 32768

# Flow settings
flow:
  memcap: 128mb
  hash-size: 65536
  prealloc: 10000
  emergency-recovery: 30

# Stream settings
stream:
  memcap: 64mb
  checksum-validation: yes
  inline: auto
  reassembly:
    memcap: 256mb
    depth: 1mb
    toserver-chunk-size: 2560
    toclient-chunk-size: 2560

# Application layer
app-layer:
  protocols:
    http:
      enabled: yes
      memcap: 64mb
    tls:
      enabled: yes
      detection-ports:
        dp: 443
    ssh:
      enabled: yes
    smtp:
      enabled: yes
    dns:
      enabled: yes
      tcp:
        enabled: yes
        detection-ports:
          dp: 53
      udp:
        enabled: yes
        detection-ports:
          dp: 53

# Rule files
default-rule-path: ./rules
rule-files:
  - suricata.rules
  - emerging-threats.rules

# Classification and reference
classification-file: ./rules/classification.config
reference-config-file: ./rules/reference.config
'''

class MLIDSDeployer:
    """
    Main deployment orchestrator
    """
    
    def __init__(self, base_dir: str = "."):
        self.base_dir = Path(base_dir).resolve()
        self.system_checker = SystemChecker()
        self.directory_manager = DirectoryManager(self.base_dir)
        self.service_manager = ServiceManager(self.base_dir)
        self.config_manager = ConfigManager(str(self.base_dir / 'configs'))
        
        logger.info(f"ML-IDS Deployer initialized for: {self.base_dir}")
    
    def run_system_check(self) -> bool:
        """
        Run comprehensive system check
        """
        logger.info("Running system compatibility check...")
        
        results = self.system_checker.run_full_check()
        
        if results['ready_for_deployment']:
            logger.info("✓ System is ready for deployment")
            return True
        else:
            logger.error("✗ System is not ready for deployment")
            logger.error("Please install missing dependencies and meet system requirements")
            return False
    
    def deploy(self, environment: str = "development", force: bool = False) -> bool:
        """
        Deploy ML-IDS pipeline
        """
        try:
            logger.info(f"Starting ML-IDS deployment for {environment} environment...")
            
            # System check
            if not force and not self.run_system_check():
                logger.error("System check failed. Use --force to override.")
                return False
            
            # Create directory structure
            if not self.directory_manager.create_directory_structure():
                logger.error("Failed to create directory structure")
                return False
            
            # Setup configuration files
            if not self.directory_manager.setup_configuration_files(self.config_manager):
                logger.error("Failed to setup configuration files")
                return False
            
            # Create startup scripts
            if not self.directory_manager.create_startup_scripts():
                logger.error("Failed to create startup scripts")
                return False
            
            # Setup external services
            if not self.service_manager.setup_kafka():
                logger.warning("Failed to setup Kafka configuration")
            
            if not self.service_manager.setup_suricata():
                logger.warning("Failed to setup Suricata configuration")
            
            # Create deployment info file
            deployment_info = {
                'deployment_time': datetime.now().isoformat(),
                'environment': environment,
                'base_directory': str(self.base_dir),
                'python_version': f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
                'platform': platform.platform()
            }
            
            with open(self.base_dir / 'deployment_info.json', 'w') as f:
                json.dump(deployment_info, f, indent=2)
            
            logger.info("✓ ML-IDS pipeline deployed successfully!")
            logger.info(f"Base directory: {self.base_dir}")
            logger.info(f"Environment: {environment}")
            logger.info("")
            logger.info("Next steps:")
            logger.info("1. Review configuration files in ./configs/")
            logger.info("2. Start the pipeline: python scripts/start_pipeline.py")
            logger.info("3. Check status: python scripts/status_pipeline.py")
            logger.info("4. Run benchmarks: python scripts/benchmark_pipeline.py")
            
            return True
            
        except Exception as e:
            logger.error(f"Deployment failed: {e}")
            return False
    
    def undeploy(self, confirm: bool = False) -> bool:
        """
        Remove ML-IDS deployment
        """
        try:
            if not confirm:
                response = input("Are you sure you want to remove the ML-IDS deployment? (yes/no): ")
                if response.lower() != 'yes':
                    logger.info("Undeployment cancelled")
                    return False
            
            logger.info("Removing ML-IDS deployment...")
            
            # Stop pipeline if running
            pid_file = self.base_dir / 'logs' / 'pipeline.pid'
            if pid_file.exists():
                logger.info("Stopping running pipeline...")
                try:
                    with open(pid_file, 'r') as f:
                        pid = int(f.read().strip())
                    os.kill(pid, signal.SIGTERM)
                    time.sleep(2)
                    pid_file.unlink()
                except Exception as e:
                    logger.warning(f"Failed to stop pipeline: {e}")
            
            # Create backup of important files
            backup_dir = self.base_dir / 'backups' / f"backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
            backup_dir.mkdir(parents=True, exist_ok=True)
            
            important_files = ['configs', 'logs', 'models']
            for item in important_files:
                item_path = self.base_dir / item
                if item_path.exists():
                    if item_path.is_dir():
                        shutil.copytree(item_path, backup_dir / item)
                    else:
                        shutil.copy2(item_path, backup_dir / item)
            
            logger.info(f"Backup created: {backup_dir}")
            
            # Remove deployment files (keep backups)
            remove_items = ['configs', 'logs', 'scripts', 'temp', 'deployment_info.json']
            for item in remove_items:
                item_path = self.base_dir / item
                if item_path.exists():
                    if item_path.is_dir():
                        shutil.rmtree(item_path)
                    else:
                        item_path.unlink()
            
            logger.info("✓ ML-IDS deployment removed successfully")
            logger.info(f"Backup available at: {backup_dir}")
            
            return True
            
        except Exception as e:
            logger.error(f"Undeployment failed: {e}")
            return False


def main():
    parser = argparse.ArgumentParser(description="ML-IDS Pipeline Deployment Tool")
    parser.add_argument("action", choices=["check", "deploy", "undeploy", "status"],
                       help="Action to perform")
    parser.add_argument("--environment", choices=["development", "testing", "production"],
                       default="development", help="Deployment environment")
    parser.add_argument("--base-dir", default=".", help="Base directory for deployment")
    parser.add_argument("--force", action="store_true", help="Force deployment despite warnings")
    parser.add_argument("--confirm", action="store_true", help="Confirm destructive actions")
    
    args = parser.parse_args()
    
    # Initialize deployer
    deployer = MLIDSDeployer(args.base_dir)
    
    try:
        if args.action == "check":
            success = deployer.run_system_check()
            sys.exit(0 if success else 1)
        
        elif args.action == "deploy":
            success = deployer.deploy(args.environment, args.force)
            sys.exit(0 if success else 1)
        
        elif args.action == "undeploy":
            success = deployer.undeploy(args.confirm)
            sys.exit(0 if success else 1)
        
        elif args.action == "status":
            # Show deployment status
            deployment_info_file = Path(args.base_dir) / 'deployment_info.json'
            
            if deployment_info_file.exists():
                with open(deployment_info_file, 'r') as f:
                    info = json.load(f)
                
                print("ML-IDS Deployment Status")
                print("=" * 40)
                print(f"Environment: {info.get('environment', 'unknown')}")
                print(f"Deployed: {info.get('deployment_time', 'unknown')}")
                print(f"Base Directory: {info.get('base_directory', 'unknown')}")
                print(f"Python Version: {info.get('python_version', 'unknown')}")
                print(f"Platform: {info.get('platform', 'unknown')}")
            else:
                print("ML-IDS not deployed in this directory")
                sys.exit(1)
    
    except KeyboardInterrupt:
        print("\nOperation cancelled")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Deployment tool error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()