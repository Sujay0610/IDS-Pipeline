#!/usr/bin/env python3
"""
Performance Monitor and Benchmarking System
Provides comprehensive monitoring, metrics collection, and performance analysis
for the ML-IDS pipeline components
"""

import os
import sys
import json
import time
import logging
import threading
import queue
import sqlite3
import psutil
import socket
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional, Callable, Tuple
from dataclasses import dataclass, asdict, field
from pathlib import Path
from collections import defaultdict, deque
import statistics
import csv

try:
    import matplotlib.pyplot as plt
    import pandas as pd
    import numpy as np
    PLOTTING_AVAILABLE = True
except ImportError:
    PLOTTING_AVAILABLE = False
    print("Matplotlib/Pandas not available. Install with: pip install matplotlib pandas")

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("Performance_Monitor")

@dataclass
class SystemMetrics:
    """
    System resource metrics
    """
    timestamp: str
    cpu_percent: float
    memory_percent: float
    memory_used_mb: float
    memory_available_mb: float
    disk_usage_percent: float
    disk_used_gb: float
    disk_free_gb: float
    network_bytes_sent: int
    network_bytes_recv: int
    network_packets_sent: int
    network_packets_recv: int
    load_average: List[float]
    process_count: int
    thread_count: int
    file_descriptors: int
    
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

@dataclass
class ComponentMetrics:
    """
    Individual component performance metrics
    """
    component_name: str
    timestamp: str
    status: str
    cpu_percent: float
    memory_mb: float
    threads_count: int
    queue_sizes: Dict[str, int]
    processing_rate: float  # items per second
    error_rate: float  # errors per second
    latency_ms: float  # average processing latency
    throughput_mbps: float  # data throughput
    custom_metrics: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

@dataclass
class PipelineMetrics:
    """
    End-to-end pipeline performance metrics
    """
    timestamp: str
    total_packets_processed: int
    total_features_extracted: int
    total_predictions_made: int
    total_alerts_generated: int
    total_incidents_created: int
    
    # Rates (per second)
    packet_ingestion_rate: float
    feature_extraction_rate: float
    prediction_rate: float
    alert_rate: float
    
    # Latencies (milliseconds)
    ingestion_to_features_latency: float
    features_to_prediction_latency: float
    prediction_to_alert_latency: float
    end_to_end_latency: float
    
    # Quality metrics
    prediction_accuracy: float
    false_positive_rate: float
    false_negative_rate: float
    
    # Error rates
    ingestion_error_rate: float
    processing_error_rate: float
    total_error_rate: float
    
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

@dataclass
class BenchmarkResult:
    """
    Benchmark test result
    """
    test_name: str
    timestamp: str
    duration_seconds: float
    test_parameters: Dict[str, Any]
    
    # Performance results
    max_throughput_pps: float  # packets per second
    avg_throughput_pps: float
    min_throughput_pps: float
    
    max_latency_ms: float
    avg_latency_ms: float
    min_latency_ms: float
    p95_latency_ms: float
    p99_latency_ms: float
    
    # Resource usage during test
    max_cpu_percent: float
    avg_cpu_percent: float
    max_memory_mb: float
    avg_memory_mb: float
    
    # Error statistics
    total_errors: int
    error_rate_percent: float
    
    # Test-specific metrics
    custom_results: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

class MetricsDatabase:
    """
    SQLite database for storing performance metrics
    """
    
    def __init__(self, db_path: str = "./logs/performance_metrics.db"):
        self.db_path = db_path
        self._init_database()
    
    def _init_database(self):
        """
        Initialize database with required tables
        """
        try:
            os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
            
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # System metrics table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS system_metrics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    cpu_percent REAL,
                    memory_percent REAL,
                    memory_used_mb REAL,
                    memory_available_mb REAL,
                    disk_usage_percent REAL,
                    disk_used_gb REAL,
                    disk_free_gb REAL,
                    network_bytes_sent INTEGER,
                    network_bytes_recv INTEGER,
                    network_packets_sent INTEGER,
                    network_packets_recv INTEGER,
                    process_count INTEGER,
                    thread_count INTEGER,
                    file_descriptors INTEGER,
                    raw_data TEXT
                )
            """)
            
            # Component metrics table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS component_metrics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    component_name TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    status TEXT,
                    cpu_percent REAL,
                    memory_mb REAL,
                    threads_count INTEGER,
                    processing_rate REAL,
                    error_rate REAL,
                    latency_ms REAL,
                    throughput_mbps REAL,
                    raw_data TEXT
                )
            """)
            
            # Pipeline metrics table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS pipeline_metrics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    total_packets_processed INTEGER,
                    total_features_extracted INTEGER,
                    total_predictions_made INTEGER,
                    total_alerts_generated INTEGER,
                    total_incidents_created INTEGER,
                    packet_ingestion_rate REAL,
                    feature_extraction_rate REAL,
                    prediction_rate REAL,
                    alert_rate REAL,
                    end_to_end_latency REAL,
                    prediction_accuracy REAL,
                    false_positive_rate REAL,
                    total_error_rate REAL,
                    raw_data TEXT
                )
            """)
            
            # Benchmark results table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS benchmark_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    test_name TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    duration_seconds REAL,
                    max_throughput_pps REAL,
                    avg_throughput_pps REAL,
                    avg_latency_ms REAL,
                    p95_latency_ms REAL,
                    p99_latency_ms REAL,
                    max_cpu_percent REAL,
                    avg_cpu_percent REAL,
                    max_memory_mb REAL,
                    avg_memory_mb REAL,
                    total_errors INTEGER,
                    error_rate_percent REAL,
                    raw_data TEXT
                )
            """)
            
            # Create indexes
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_system_timestamp ON system_metrics(timestamp)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_component_timestamp ON component_metrics(timestamp, component_name)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_pipeline_timestamp ON pipeline_metrics(timestamp)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_benchmark_timestamp ON benchmark_results(timestamp, test_name)")
            
            conn.commit()
            conn.close()
            
            logger.info(f"Metrics database initialized: {self.db_path}")
            
        except Exception as e:
            logger.error(f"Database initialization error: {e}")
    
    def store_system_metrics(self, metrics: SystemMetrics) -> bool:
        """
        Store system metrics in database
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute("""
                INSERT INTO system_metrics (
                    timestamp, cpu_percent, memory_percent, memory_used_mb, memory_available_mb,
                    disk_usage_percent, disk_used_gb, disk_free_gb, network_bytes_sent,
                    network_bytes_recv, network_packets_sent, network_packets_recv,
                    process_count, thread_count, file_descriptors, raw_data
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                metrics.timestamp, metrics.cpu_percent, metrics.memory_percent,
                metrics.memory_used_mb, metrics.memory_available_mb, metrics.disk_usage_percent,
                metrics.disk_used_gb, metrics.disk_free_gb, metrics.network_bytes_sent,
                metrics.network_bytes_recv, metrics.network_packets_sent, metrics.network_packets_recv,
                metrics.process_count, metrics.thread_count, metrics.file_descriptors,
                json.dumps(metrics.to_dict())
            ))
            
            conn.commit()
            conn.close()
            return True
            
        except Exception as e:
            logger.error(f"Error storing system metrics: {e}")
            return False
    
    def store_component_metrics(self, metrics: ComponentMetrics) -> bool:
        """
        Store component metrics in database
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute("""
                INSERT INTO component_metrics (
                    component_name, timestamp, status, cpu_percent, memory_mb, threads_count,
                    processing_rate, error_rate, latency_ms, throughput_mbps, raw_data
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                metrics.component_name, metrics.timestamp, metrics.status, metrics.cpu_percent,
                metrics.memory_mb, metrics.threads_count, metrics.processing_rate,
                metrics.error_rate, metrics.latency_ms, metrics.throughput_mbps,
                json.dumps(metrics.to_dict())
            ))
            
            conn.commit()
            conn.close()
            return True
            
        except Exception as e:
            logger.error(f"Error storing component metrics: {e}")
            return False
    
    def store_pipeline_metrics(self, metrics: PipelineMetrics) -> bool:
        """
        Store pipeline metrics in database
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute("""
                INSERT INTO pipeline_metrics (
                    timestamp, total_packets_processed, total_features_extracted,
                    total_predictions_made, total_alerts_generated, total_incidents_created,
                    packet_ingestion_rate, feature_extraction_rate, prediction_rate, alert_rate,
                    end_to_end_latency, prediction_accuracy, false_positive_rate,
                    total_error_rate, raw_data
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                metrics.timestamp, metrics.total_packets_processed, metrics.total_features_extracted,
                metrics.total_predictions_made, metrics.total_alerts_generated, metrics.total_incidents_created,
                metrics.packet_ingestion_rate, metrics.feature_extraction_rate, metrics.prediction_rate,
                metrics.alert_rate, metrics.end_to_end_latency, metrics.prediction_accuracy,
                metrics.false_positive_rate, metrics.total_error_rate, json.dumps(metrics.to_dict())
            ))
            
            conn.commit()
            conn.close()
            return True
            
        except Exception as e:
            logger.error(f"Error storing pipeline metrics: {e}")
            return False
    
    def store_benchmark_result(self, result: BenchmarkResult) -> bool:
        """
        Store benchmark result in database
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute("""
                INSERT INTO benchmark_results (
                    test_name, timestamp, duration_seconds, max_throughput_pps, avg_throughput_pps,
                    avg_latency_ms, p95_latency_ms, p99_latency_ms, max_cpu_percent, avg_cpu_percent,
                    max_memory_mb, avg_memory_mb, total_errors, error_rate_percent, raw_data
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                result.test_name, result.timestamp, result.duration_seconds, result.max_throughput_pps,
                result.avg_throughput_pps, result.avg_latency_ms, result.p95_latency_ms,
                result.p99_latency_ms, result.max_cpu_percent, result.avg_cpu_percent,
                result.max_memory_mb, result.avg_memory_mb, result.total_errors,
                result.error_rate_percent, json.dumps(result.to_dict())
            ))
            
            conn.commit()
            conn.close()
            return True
            
        except Exception as e:
            logger.error(f"Error storing benchmark result: {e}")
            return False
    
    def get_metrics(self, table: str, start_time: str = None, end_time: str = None, limit: int = 1000) -> List[Dict[str, Any]]:
        """
        Retrieve metrics from database
        """
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            query = f"SELECT * FROM {table} WHERE 1=1"
            params = []
            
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
            
            metrics = [dict(row) for row in rows]
            conn.close()
            
            return metrics
            
        except Exception as e:
            logger.error(f"Error retrieving metrics: {e}")
            return []

class SystemMonitor:
    """
    System resource monitoring
    """
    
    def __init__(self):
        self.last_network_stats = None
        self.monitoring_start_time = time.time()
    
    def collect_system_metrics(self) -> SystemMetrics:
        """
        Collect current system metrics
        """
        try:
            # CPU metrics
            cpu_percent = psutil.cpu_percent(interval=1)
            
            # Memory metrics
            memory = psutil.virtual_memory()
            memory_percent = memory.percent
            memory_used_mb = memory.used / 1024 / 1024
            memory_available_mb = memory.available / 1024 / 1024
            
            # Disk metrics
            disk = psutil.disk_usage('/')
            disk_usage_percent = (disk.used / disk.total) * 100
            disk_used_gb = disk.used / 1024 / 1024 / 1024
            disk_free_gb = disk.free / 1024 / 1024 / 1024
            
            # Network metrics
            network = psutil.net_io_counters()
            network_bytes_sent = network.bytes_sent
            network_bytes_recv = network.bytes_recv
            network_packets_sent = network.packets_sent
            network_packets_recv = network.packets_recv
            
            # Load average (Unix-like systems)
            try:
                load_avg = list(psutil.getloadavg())
            except AttributeError:
                # Windows doesn't have load average
                load_avg = [0.0, 0.0, 0.0]
            
            # Process metrics
            process_count = len(psutil.pids())
            
            # Current process metrics
            current_process = psutil.Process()
            thread_count = current_process.num_threads()
            
            try:
                file_descriptors = current_process.num_fds()
            except AttributeError:
                # Windows doesn't have file descriptors
                file_descriptors = 0
            
            return SystemMetrics(
                timestamp=datetime.now().isoformat(),
                cpu_percent=cpu_percent,
                memory_percent=memory_percent,
                memory_used_mb=memory_used_mb,
                memory_available_mb=memory_available_mb,
                disk_usage_percent=disk_usage_percent,
                disk_used_gb=disk_used_gb,
                disk_free_gb=disk_free_gb,
                network_bytes_sent=network_bytes_sent,
                network_bytes_recv=network_bytes_recv,
                network_packets_sent=network_packets_sent,
                network_packets_recv=network_packets_recv,
                load_average=load_avg,
                process_count=process_count,
                thread_count=thread_count,
                file_descriptors=file_descriptors
            )
            
        except Exception as e:
            logger.error(f"Error collecting system metrics: {e}")
            return None

class ComponentMonitor:
    """
    Individual component monitoring
    """
    
    def __init__(self):
        self.component_processes = {}
        self.last_metrics = {}
    
    def register_component(self, component_name: str, component_instance: Any):
        """
        Register a component for monitoring
        """
        self.component_processes[component_name] = component_instance
        logger.info(f"Registered component for monitoring: {component_name}")
    
    def collect_component_metrics(self, component_name: str) -> Optional[ComponentMetrics]:
        """
        Collect metrics for a specific component
        """
        try:
            if component_name not in self.component_processes:
                return None
            
            component = self.component_processes[component_name]
            
            # Get component status
            status = "unknown"
            if hasattr(component, 'get_status'):
                status = component.get_status()
            elif hasattr(component, 'is_running'):
                status = "running" if component.is_running() else "stopped"
            
            # Get component statistics
            stats = {}
            if hasattr(component, 'get_stats'):
                stats = component.get_stats()
            
            # Calculate metrics
            processing_rate = stats.get('processing_rate', 0.0)
            error_rate = stats.get('error_rate', 0.0)
            latency_ms = stats.get('avg_latency_ms', 0.0)
            throughput_mbps = stats.get('throughput_mbps', 0.0)
            queue_sizes = stats.get('queue_sizes', {})
            
            # Get process metrics (if available)
            cpu_percent = 0.0
            memory_mb = 0.0
            threads_count = 0
            
            try:
                if hasattr(component, 'process'):
                    process = component.process
                    if isinstance(process, psutil.Process):
                        cpu_percent = process.cpu_percent()
                        memory_mb = process.memory_info().rss / 1024 / 1024
                        threads_count = process.num_threads()
                else:
                    # Use current process as fallback
                    current_process = psutil.Process()
                    cpu_percent = current_process.cpu_percent() / psutil.cpu_count()  # Normalize
                    memory_mb = current_process.memory_info().rss / 1024 / 1024 / len(self.component_processes)
                    threads_count = current_process.num_threads()
            except Exception:
                pass
            
            return ComponentMetrics(
                component_name=component_name,
                timestamp=datetime.now().isoformat(),
                status=status,
                cpu_percent=cpu_percent,
                memory_mb=memory_mb,
                threads_count=threads_count,
                queue_sizes=queue_sizes,
                processing_rate=processing_rate,
                error_rate=error_rate,
                latency_ms=latency_ms,
                throughput_mbps=throughput_mbps,
                custom_metrics=stats
            )
            
        except Exception as e:
            logger.error(f"Error collecting metrics for component {component_name}: {e}")
            return None

class BenchmarkSuite:
    """
    Performance benchmarking suite
    """
    
    def __init__(self, pipeline_orchestrator=None):
        self.orchestrator = pipeline_orchestrator
        self.benchmark_results = []
    
    def run_throughput_benchmark(self, duration_seconds: int = 60, 
                                packet_rates: List[int] = None) -> List[BenchmarkResult]:
        """
        Run throughput benchmark with different packet rates
        """
        if packet_rates is None:
            packet_rates = [100, 500, 1000, 2000, 5000]
        
        results = []
        
        for rate in packet_rates:
            logger.info(f"Running throughput benchmark at {rate} pps")
            
            result = self._run_single_throughput_test(
                packet_rate=rate,
                duration_seconds=duration_seconds
            )
            
            if result:
                results.append(result)
                self.benchmark_results.append(result)
            
            # Wait between tests
            time.sleep(5)
        
        return results
    
    def _run_single_throughput_test(self, packet_rate: int, duration_seconds: int) -> Optional[BenchmarkResult]:
        """
        Run a single throughput test
        """
        try:
            test_name = f"throughput_test_{packet_rate}pps"
            start_time = time.time()
            
            # Metrics collection
            throughput_samples = []
            latency_samples = []
            cpu_samples = []
            memory_samples = []
            error_count = 0
            
            # Start monitoring
            monitoring_interval = 1.0
            monitoring_thread = threading.Thread(
                target=self._collect_benchmark_metrics,
                args=(throughput_samples, latency_samples, cpu_samples, memory_samples, duration_seconds, monitoring_interval),
                daemon=True
            )
            monitoring_thread.start()
            
            # Run traffic simulation
            if self.orchestrator:
                simulation_thread = threading.Thread(
                    target=self.orchestrator.simulate_traffic,
                    args=(duration_seconds, packet_rate),
                    daemon=True
                )
                simulation_thread.start()
                simulation_thread.join()
            else:
                # Simulate without orchestrator
                self._simulate_load(packet_rate, duration_seconds)
            
            # Wait for monitoring to complete
            monitoring_thread.join()
            
            end_time = time.time()
            actual_duration = end_time - start_time
            
            # Calculate results
            if throughput_samples:
                max_throughput = max(throughput_samples)
                avg_throughput = statistics.mean(throughput_samples)
                min_throughput = min(throughput_samples)
            else:
                max_throughput = avg_throughput = min_throughput = 0
            
            if latency_samples:
                max_latency = max(latency_samples)
                avg_latency = statistics.mean(latency_samples)
                min_latency = min(latency_samples)
                p95_latency = np.percentile(latency_samples, 95) if latency_samples else 0
                p99_latency = np.percentile(latency_samples, 99) if latency_samples else 0
            else:
                max_latency = avg_latency = min_latency = p95_latency = p99_latency = 0
            
            if cpu_samples:
                max_cpu = max(cpu_samples)
                avg_cpu = statistics.mean(cpu_samples)
            else:
                max_cpu = avg_cpu = 0
            
            if memory_samples:
                max_memory = max(memory_samples)
                avg_memory = statistics.mean(memory_samples)
            else:
                max_memory = avg_memory = 0
            
            total_packets = packet_rate * duration_seconds
            error_rate = (error_count / total_packets * 100) if total_packets > 0 else 0
            
            result = BenchmarkResult(
                test_name=test_name,
                timestamp=datetime.now().isoformat(),
                duration_seconds=actual_duration,
                test_parameters={"packet_rate": packet_rate, "duration": duration_seconds},
                max_throughput_pps=max_throughput,
                avg_throughput_pps=avg_throughput,
                min_throughput_pps=min_throughput,
                max_latency_ms=max_latency,
                avg_latency_ms=avg_latency,
                min_latency_ms=min_latency,
                p95_latency_ms=p95_latency,
                p99_latency_ms=p99_latency,
                max_cpu_percent=max_cpu,
                avg_cpu_percent=avg_cpu,
                max_memory_mb=max_memory,
                avg_memory_mb=avg_memory,
                total_errors=error_count,
                error_rate_percent=error_rate
            )
            
            logger.info(f"Benchmark completed: {test_name} - Avg throughput: {avg_throughput:.1f} pps, Avg latency: {avg_latency:.1f} ms")
            
            return result
            
        except Exception as e:
            logger.error(f"Benchmark test error: {e}")
            return None
    
    def _collect_benchmark_metrics(self, throughput_samples: List[float], latency_samples: List[float],
                                 cpu_samples: List[float], memory_samples: List[float],
                                 duration: int, interval: float):
        """
        Collect metrics during benchmark test
        """
        start_time = time.time()
        
        while time.time() - start_time < duration:
            try:
                # Collect system metrics
                cpu_percent = psutil.cpu_percent(interval=0.1)
                memory_mb = psutil.virtual_memory().used / 1024 / 1024
                
                cpu_samples.append(cpu_percent)
                memory_samples.append(memory_mb)
                
                # Collect pipeline metrics (if orchestrator available)
                if self.orchestrator:
                    stats = self.orchestrator.get_pipeline_stats()
                    throughput_samples.append(stats.packets_per_second)
                    
                    # Simulate latency measurement
                    latency_ms = 10 + (cpu_percent / 10)  # Simple latency model
                    latency_samples.append(latency_ms)
                
                time.sleep(interval)
                
            except Exception as e:
                logger.error(f"Metrics collection error: {e}")
    
    def _simulate_load(self, packet_rate: int, duration: int):
        """
        Simulate load without orchestrator
        """
        start_time = time.time()
        packet_count = 0
        
        while time.time() - start_time < duration:
            # Simulate packet processing
            time.sleep(1.0 / packet_rate)
            packet_count += 1
        
        logger.info(f"Simulated {packet_count} packets at {packet_rate} pps")
    
    def run_stress_test(self, max_packet_rate: int = 10000, duration_seconds: int = 300) -> BenchmarkResult:
        """
        Run stress test to find maximum sustainable throughput
        """
        logger.info(f"Running stress test up to {max_packet_rate} pps for {duration_seconds}s")
        
        # Start with low rate and gradually increase
        current_rate = 100
        step_size = 100
        step_duration = 30
        
        max_sustainable_rate = 0
        stress_results = []
        
        start_time = time.time()
        
        while current_rate <= max_packet_rate and (time.time() - start_time) < duration_seconds:
            logger.info(f"Testing stress level: {current_rate} pps")
            
            # Run short test at current rate
            result = self._run_single_throughput_test(current_rate, step_duration)
            
            if result:
                stress_results.append(result)
                
                # Check if system can handle this rate
                if (result.avg_throughput_pps >= current_rate * 0.9 and  # 90% of target throughput
                    result.avg_cpu_percent < 90 and  # CPU below 90%
                    result.error_rate_percent < 5):  # Error rate below 5%
                    
                    max_sustainable_rate = current_rate
                    current_rate += step_size
                else:
                    logger.info(f"System stressed at {current_rate} pps")
                    break
            else:
                break
        
        # Create stress test result
        stress_result = BenchmarkResult(
            test_name="stress_test",
            timestamp=datetime.now().isoformat(),
            duration_seconds=time.time() - start_time,
            test_parameters={"max_packet_rate": max_packet_rate, "step_size": step_size},
            max_throughput_pps=max_sustainable_rate,
            avg_throughput_pps=max_sustainable_rate,
            min_throughput_pps=100,
            max_latency_ms=max([r.max_latency_ms for r in stress_results]) if stress_results else 0,
            avg_latency_ms=statistics.mean([r.avg_latency_ms for r in stress_results]) if stress_results else 0,
            min_latency_ms=min([r.min_latency_ms for r in stress_results]) if stress_results else 0,
            p95_latency_ms=max([r.p95_latency_ms for r in stress_results]) if stress_results else 0,
            p99_latency_ms=max([r.p99_latency_ms for r in stress_results]) if stress_results else 0,
            max_cpu_percent=max([r.max_cpu_percent for r in stress_results]) if stress_results else 0,
            avg_cpu_percent=statistics.mean([r.avg_cpu_percent for r in stress_results]) if stress_results else 0,
            max_memory_mb=max([r.max_memory_mb for r in stress_results]) if stress_results else 0,
            avg_memory_mb=statistics.mean([r.avg_memory_mb for r in stress_results]) if stress_results else 0,
            total_errors=sum([r.total_errors for r in stress_results]),
            error_rate_percent=statistics.mean([r.error_rate_percent for r in stress_results]) if stress_results else 0,
            custom_results={"max_sustainable_rate": max_sustainable_rate, "test_steps": len(stress_results)}
        )
        
        self.benchmark_results.append(stress_result)
        
        logger.info(f"Stress test completed. Max sustainable rate: {max_sustainable_rate} pps")
        
        return stress_result

class PerformanceMonitor:
    """
    Main performance monitoring system
    """
    
    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {
            "monitoring_interval": 10.0,
            "database_path": "./logs/performance_metrics.db",
            "log_dir": "./logs",
            "enable_system_monitoring": True,
            "enable_component_monitoring": True,
            "enable_pipeline_monitoring": True,
            "retention_days": 30,
            "alert_thresholds": {
                "cpu_percent": 80,
                "memory_percent": 85,
                "disk_percent": 90,
                "error_rate_percent": 5,
                "latency_ms": 1000
            }
        }
        
        # Initialize components
        self.database = MetricsDatabase(self.config["database_path"])
        self.system_monitor = SystemMonitor()
        self.component_monitor = ComponentMonitor()
        self.benchmark_suite = BenchmarkSuite()
        
        # Monitoring state
        self.running = False
        self.monitoring_threads = []
        
        # Alert system
        self.alert_callbacks = []
        
        # Statistics
        self.stats = {
            "monitoring_start_time": None,
            "metrics_collected": 0,
            "alerts_triggered": 0,
            "benchmarks_run": 0
        }
        
        logger.info("Performance monitor initialized")
    
    def register_component(self, component_name: str, component_instance: Any):
        """
        Register a component for monitoring
        """
        self.component_monitor.register_component(component_name, component_instance)
    
    def register_alert_callback(self, callback: Callable[[str, Dict[str, Any]], None]):
        """
        Register callback for performance alerts
        """
        self.alert_callbacks.append(callback)
    
    def start_monitoring(self) -> bool:
        """
        Start performance monitoring
        """
        try:
            if self.running:
                logger.warning("Performance monitoring is already running")
                return True
            
            self.running = True
            self.stats["monitoring_start_time"] = datetime.now().isoformat()
            
            # Start system monitoring thread
            if self.config["enable_system_monitoring"]:
                system_thread = threading.Thread(
                    target=self._system_monitoring_worker,
                    daemon=True
                )
                system_thread.start()
                self.monitoring_threads.append(system_thread)
            
            # Start component monitoring thread
            if self.config["enable_component_monitoring"]:
                component_thread = threading.Thread(
                    target=self._component_monitoring_worker,
                    daemon=True
                )
                component_thread.start()
                self.monitoring_threads.append(component_thread)
            
            # Start pipeline monitoring thread
            if self.config["enable_pipeline_monitoring"]:
                pipeline_thread = threading.Thread(
                    target=self._pipeline_monitoring_worker,
                    daemon=True
                )
                pipeline_thread.start()
                self.monitoring_threads.append(pipeline_thread)
            
            logger.info("Performance monitoring started")
            return True
            
        except Exception as e:
            logger.error(f"Failed to start performance monitoring: {e}")
            return False
    
    def _system_monitoring_worker(self):
        """
        System monitoring worker thread
        """
        logger.info("System monitoring worker started")
        
        while self.running:
            try:
                # Collect system metrics
                metrics = self.system_monitor.collect_system_metrics()
                
                if metrics:
                    # Store in database
                    self.database.store_system_metrics(metrics)
                    self.stats["metrics_collected"] += 1
                    
                    # Check for alerts
                    self._check_system_alerts(metrics)
                
                time.sleep(self.config["monitoring_interval"])
                
            except Exception as e:
                logger.error(f"System monitoring worker error: {e}")
    
    def _component_monitoring_worker(self):
        """
        Component monitoring worker thread
        """
        logger.info("Component monitoring worker started")
        
        while self.running:
            try:
                # Collect metrics for all registered components
                for component_name in self.component_monitor.component_processes:
                    metrics = self.component_monitor.collect_component_metrics(component_name)
                    
                    if metrics:
                        # Store in database
                        self.database.store_component_metrics(metrics)
                        self.stats["metrics_collected"] += 1
                        
                        # Check for alerts
                        self._check_component_alerts(metrics)
                
                time.sleep(self.config["monitoring_interval"])
                
            except Exception as e:
                logger.error(f"Component monitoring worker error: {e}")
    
    def _pipeline_monitoring_worker(self):
        """
        Pipeline monitoring worker thread
        """
        logger.info("Pipeline monitoring worker started")
        
        while self.running:
            try:
                # This would collect pipeline-wide metrics
                # For now, we'll create a placeholder
                pipeline_metrics = PipelineMetrics(
                    timestamp=datetime.now().isoformat(),
                    total_packets_processed=0,
                    total_features_extracted=0,
                    total_predictions_made=0,
                    total_alerts_generated=0,
                    total_incidents_created=0,
                    packet_ingestion_rate=0.0,
                    feature_extraction_rate=0.0,
                    prediction_rate=0.0,
                    alert_rate=0.0,
                    ingestion_to_features_latency=0.0,
                    features_to_prediction_latency=0.0,
                    prediction_to_alert_latency=0.0,
                    end_to_end_latency=0.0,
                    prediction_accuracy=0.0,
                    false_positive_rate=0.0,
                    false_negative_rate=0.0,
                    ingestion_error_rate=0.0,
                    processing_error_rate=0.0,
                    total_error_rate=0.0
                )
                
                # Store in database
                self.database.store_pipeline_metrics(pipeline_metrics)
                self.stats["metrics_collected"] += 1
                
                time.sleep(self.config["monitoring_interval"])
                
            except Exception as e:
                logger.error(f"Pipeline monitoring worker error: {e}")
    
    def _check_system_alerts(self, metrics: SystemMetrics):
        """
        Check system metrics for alert conditions
        """
        try:
            alerts = []
            
            if metrics.cpu_percent > self.config["alert_thresholds"]["cpu_percent"]:
                alerts.append({
                    "type": "high_cpu",
                    "message": f"High CPU usage: {metrics.cpu_percent:.1f}%",
                    "value": metrics.cpu_percent,
                    "threshold": self.config["alert_thresholds"]["cpu_percent"]
                })
            
            if metrics.memory_percent > self.config["alert_thresholds"]["memory_percent"]:
                alerts.append({
                    "type": "high_memory",
                    "message": f"High memory usage: {metrics.memory_percent:.1f}%",
                    "value": metrics.memory_percent,
                    "threshold": self.config["alert_thresholds"]["memory_percent"]
                })
            
            if metrics.disk_usage_percent > self.config["alert_thresholds"]["disk_percent"]:
                alerts.append({
                    "type": "high_disk",
                    "message": f"High disk usage: {metrics.disk_usage_percent:.1f}%",
                    "value": metrics.disk_usage_percent,
                    "threshold": self.config["alert_thresholds"]["disk_percent"]
                })
            
            # Trigger alerts
            for alert in alerts:
                self._trigger_alert("system", alert)
                
        except Exception as e:
            logger.error(f"System alert check error: {e}")
    
    def _check_component_alerts(self, metrics: ComponentMetrics):
        """
        Check component metrics for alert conditions
        """
        try:
            alerts = []
            
            if metrics.error_rate > self.config["alert_thresholds"]["error_rate_percent"]:
                alerts.append({
                    "type": "high_error_rate",
                    "message": f"High error rate in {metrics.component_name}: {metrics.error_rate:.1f}%",
                    "value": metrics.error_rate,
                    "threshold": self.config["alert_thresholds"]["error_rate_percent"]
                })
            
            if metrics.latency_ms > self.config["alert_thresholds"]["latency_ms"]:
                alerts.append({
                    "type": "high_latency",
                    "message": f"High latency in {metrics.component_name}: {metrics.latency_ms:.1f}ms",
                    "value": metrics.latency_ms,
                    "threshold": self.config["alert_thresholds"]["latency_ms"]
                })
            
            # Trigger alerts
            for alert in alerts:
                self._trigger_alert(metrics.component_name, alert)
                
        except Exception as e:
            logger.error(f"Component alert check error: {e}")
    
    def _trigger_alert(self, source: str, alert: Dict[str, Any]):
        """
        Trigger performance alert
        """
        try:
            self.stats["alerts_triggered"] += 1
            
            alert_data = {
                "timestamp": datetime.now().isoformat(),
                "source": source,
                "alert": alert
            }
            
            logger.warning(f"PERFORMANCE ALERT [{source}]: {alert['message']}")
            
            # Call registered callbacks
            for callback in self.alert_callbacks:
                try:
                    callback(source, alert_data)
                except Exception as e:
                    logger.error(f"Alert callback error: {e}")
                    
        except Exception as e:
            logger.error(f"Alert trigger error: {e}")
    
    def run_benchmark(self, benchmark_type: str = "throughput", **kwargs) -> Optional[BenchmarkResult]:
        """
        Run performance benchmark
        """
        try:
            self.stats["benchmarks_run"] += 1
            
            if benchmark_type == "throughput":
                duration = kwargs.get("duration", 60)
                packet_rates = kwargs.get("packet_rates", [100, 500, 1000])
                results = self.benchmark_suite.run_throughput_benchmark(duration, packet_rates)
                
                # Store results in database
                for result in results:
                    self.database.store_benchmark_result(result)
                
                return results[-1] if results else None
            
            elif benchmark_type == "stress":
                max_rate = kwargs.get("max_packet_rate", 10000)
                duration = kwargs.get("duration", 300)
                result = self.benchmark_suite.run_stress_test(max_rate, duration)
                
                # Store result in database
                if result:
                    self.database.store_benchmark_result(result)
                
                return result
            
            else:
                logger.error(f"Unknown benchmark type: {benchmark_type}")
                return None
                
        except Exception as e:
            logger.error(f"Benchmark error: {e}")
            return None
    
    def generate_report(self, start_time: str = None, end_time: str = None, 
                       output_file: str = None) -> Dict[str, Any]:
        """
        Generate performance report
        """
        try:
            if not start_time:
                start_time = (datetime.now() - timedelta(hours=24)).isoformat()
            
            if not end_time:
                end_time = datetime.now().isoformat()
            
            # Get metrics from database
            system_metrics = self.database.get_metrics("system_metrics", start_time, end_time)
            component_metrics = self.database.get_metrics("component_metrics", start_time, end_time)
            pipeline_metrics = self.database.get_metrics("pipeline_metrics", start_time, end_time)
            benchmark_results = self.database.get_metrics("benchmark_results", start_time, end_time)
            
            # Generate report
            report = {
                "report_generated": datetime.now().isoformat(),
                "period": {"start": start_time, "end": end_time},
                "summary": {
                    "system_metrics_count": len(system_metrics),
                    "component_metrics_count": len(component_metrics),
                    "pipeline_metrics_count": len(pipeline_metrics),
                    "benchmark_results_count": len(benchmark_results)
                },
                "system_performance": self._analyze_system_metrics(system_metrics),
                "component_performance": self._analyze_component_metrics(component_metrics),
                "pipeline_performance": self._analyze_pipeline_metrics(pipeline_metrics),
                "benchmark_summary": self._analyze_benchmark_results(benchmark_results),
                "monitoring_stats": self.stats
            }
            
            # Save report to file if requested
            if output_file:
                with open(output_file, 'w') as f:
                    json.dump(report, f, indent=2)
                logger.info(f"Performance report saved to {output_file}")
            
            return report
            
        except Exception as e:
            logger.error(f"Report generation error: {e}")
            return {}
    
    def _analyze_system_metrics(self, metrics: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Analyze system metrics
        """
        if not metrics:
            return {}
        
        cpu_values = [m['cpu_percent'] for m in metrics if m['cpu_percent'] is not None]
        memory_values = [m['memory_percent'] for m in metrics if m['memory_percent'] is not None]
        
        return {
            "cpu_usage": {
                "avg": statistics.mean(cpu_values) if cpu_values else 0,
                "max": max(cpu_values) if cpu_values else 0,
                "min": min(cpu_values) if cpu_values else 0
            },
            "memory_usage": {
                "avg": statistics.mean(memory_values) if memory_values else 0,
                "max": max(memory_values) if memory_values else 0,
                "min": min(memory_values) if memory_values else 0
            }
        }
    
    def _analyze_component_metrics(self, metrics: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Analyze component metrics
        """
        if not metrics:
            return {}
        
        # Group by component
        by_component = defaultdict(list)
        for metric in metrics:
            by_component[metric['component_name']].append(metric)
        
        analysis = {}
        for component_name, component_metrics in by_component.items():
            processing_rates = [m['processing_rate'] for m in component_metrics if m['processing_rate'] is not None]
            error_rates = [m['error_rate'] for m in component_metrics if m['error_rate'] is not None]
            latencies = [m['latency_ms'] for m in component_metrics if m['latency_ms'] is not None]
            
            analysis[component_name] = {
                "processing_rate": {
                    "avg": statistics.mean(processing_rates) if processing_rates else 0,
                    "max": max(processing_rates) if processing_rates else 0
                },
                "error_rate": {
                    "avg": statistics.mean(error_rates) if error_rates else 0,
                    "max": max(error_rates) if error_rates else 0
                },
                "latency": {
                    "avg": statistics.mean(latencies) if latencies else 0,
                    "max": max(latencies) if latencies else 0
                }
            }
        
        return analysis
    
    def _analyze_pipeline_metrics(self, metrics: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Analyze pipeline metrics
        """
        if not metrics:
            return {}
        
        packet_rates = [m['packet_ingestion_rate'] for m in metrics if m['packet_ingestion_rate'] is not None]
        prediction_rates = [m['prediction_rate'] for m in metrics if m['prediction_rate'] is not None]
        latencies = [m['end_to_end_latency'] for m in metrics if m['end_to_end_latency'] is not None]
        
        return {
            "packet_ingestion_rate": {
                "avg": statistics.mean(packet_rates) if packet_rates else 0,
                "max": max(packet_rates) if packet_rates else 0
            },
            "prediction_rate": {
                "avg": statistics.mean(prediction_rates) if prediction_rates else 0,
                "max": max(prediction_rates) if prediction_rates else 0
            },
            "end_to_end_latency": {
                "avg": statistics.mean(latencies) if latencies else 0,
                "max": max(latencies) if latencies else 0
            }
        }
    
    def _analyze_benchmark_results(self, results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Analyze benchmark results
        """
        if not results:
            return {}
        
        throughput_values = [r['avg_throughput_pps'] for r in results if r['avg_throughput_pps'] is not None]
        latency_values = [r['avg_latency_ms'] for r in results if r['avg_latency_ms'] is not None]
        
        return {
            "throughput": {
                "max": max(throughput_values) if throughput_values else 0,
                "avg": statistics.mean(throughput_values) if throughput_values else 0
            },
            "latency": {
                "avg": statistics.mean(latency_values) if latency_values else 0,
                "min": min(latency_values) if latency_values else 0
            },
            "total_benchmarks": len(results)
        }
    
    def stop_monitoring(self):
        """
        Stop performance monitoring
        """
        logger.info("Stopping performance monitoring")
        
        self.running = False
        
        # Wait for monitoring threads
        for thread in self.monitoring_threads:
            thread.join(timeout=5)
        
        logger.info("Performance monitoring stopped")
    
    def get_stats(self) -> Dict[str, Any]:
        """
        Get monitoring statistics
        """
        return self.stats.copy()


if __name__ == "__main__":
    # Example usage
    config = {
        "monitoring_interval": 5.0,
        "alert_thresholds": {
            "cpu_percent": 80,
            "memory_percent": 85,
            "error_rate_percent": 5,
            "latency_ms": 500
        }
    }
    
    monitor = PerformanceMonitor(config)
    
    # Register alert callback
    def alert_handler(source: str, alert_data: Dict[str, Any]):
        print(f"ALERT from {source}: {alert_data['alert']['message']}")
    
    monitor.register_alert_callback(alert_handler)
    
    try:
        # Start monitoring
        if monitor.start_monitoring():
            print("Performance monitoring started")
            
            # Run for a short time
            time.sleep(30)
            
            # Run a benchmark
            print("Running throughput benchmark...")
            result = monitor.run_benchmark("throughput", duration=30, packet_rates=[100, 500])
            
            if result:
                print(f"Benchmark completed: {result.avg_throughput_pps:.1f} pps avg throughput")
            
            # Generate report
            print("Generating performance report...")
            report = monitor.generate_report(output_file="./logs/performance_report.json")
            
            print(f"Report generated with {report.get('summary', {}).get('system_metrics_count', 0)} system metrics")
        
    except KeyboardInterrupt:
        print("\nStopping monitoring...")
    finally:
        monitor.stop_monitoring()
        print("Monitoring stopped")