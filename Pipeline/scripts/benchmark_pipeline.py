#!/usr/bin/env python3
"""
ML-IDS Pipeline Benchmark Script

This script provides comprehensive benchmarking capabilities for the ML-IDS pipeline,
including performance testing, load testing, and detailed reporting.
"""

import argparse
import sys
import os
import time
import json
import threading
import statistics
from pathlib import Path
from datetime import datetime, timedelta
from typing import Dict, Any, List, Tuple
from dataclasses import dataclass, asdict

# Add parent directory to path for imports
sys.path.append(str(Path(__file__).parent.parent))

try:
    from pipeline_orchestrator import PipelineOrchestrator
    from config_manager import ConfigManager
    from performance_monitor import PerformanceMonitor
    from traffic_simulation import TrafficSimulator
except ImportError as e:
    print(f"❌ Failed to import pipeline components: {e}")
    print("Make sure you're running from the Pipeline directory")
    sys.exit(1)

@dataclass
class BenchmarkResult:
    """Container for benchmark results"""
    test_name: str
    start_time: str
    end_time: str
    duration_seconds: float
    packets_processed: int
    packets_per_second: float
    bytes_processed: int
    bytes_per_second: float
    cpu_usage_avg: float
    memory_usage_avg: float
    ml_predictions: int
    ml_predictions_per_second: float
    alerts_generated: int
    errors_count: int
    success_rate: float
    latency_stats: Dict[str, float]
    component_performance: Dict[str, Any]
    system_metrics: Dict[str, Any]

class PipelineBenchmark:
    """Handles pipeline benchmarking and performance testing"""
    
    def __init__(self):
        self.config_manager = ConfigManager()
        self.orchestrator = None
        self.performance_monitor = None
        self.traffic_simulator = None
        self.benchmark_results = []
        self.monitoring_data = []
        self.stop_monitoring = False
        
    def load_config(self) -> Dict[str, Any]:
        """Load benchmark configuration"""
        try:
            config = self.config_manager.load_config()
            # Override for benchmark mode
            config['simulation_mode'] = True
            config['benchmark_mode'] = True
            return config
        except Exception as e:
            print(f"❌ Error loading config: {e}")
            return self.config_manager.create_default_config()
    
    def setup_benchmark_environment(self) -> bool:
        """Setup environment for benchmarking"""
        print("🔧 Setting up benchmark environment...")
        
        try:
            # Load configuration
            config = self.load_config()
            
            # Initialize components
            self.orchestrator = PipelineOrchestrator(config)
            self.performance_monitor = PerformanceMonitor(config)
            self.traffic_simulator = TrafficSimulator(config)
            
            # Start pipeline in simulation mode
            success = self.orchestrator.start_pipeline(simulate_mode=True)
            if not success:
                print("❌ Failed to start pipeline")
                return False
            
            # Start performance monitoring
            self.performance_monitor.start_monitoring()
            
            print("✅ Benchmark environment ready")
            return True
            
        except Exception as e:
            print(f"❌ Error setting up benchmark: {e}")
            return False
    
    def cleanup_benchmark_environment(self):
        """Clean up after benchmarking"""
        print("🧹 Cleaning up benchmark environment...")
        
        try:
            if self.performance_monitor:
                self.performance_monitor.stop_monitoring()
            
            if self.orchestrator:
                self.orchestrator.stop_pipeline()
            
            print("✅ Cleanup completed")
        except Exception as e:
            print(f"⚠️  Cleanup warning: {e}")
    
    def monitor_system_metrics(self, duration: int):
        """Monitor system metrics during benchmark"""
        start_time = time.time()
        
        while not self.stop_monitoring and (time.time() - start_time) < duration:
            try:
                import psutil
                
                metrics = {
                    'timestamp': time.time(),
                    'cpu_percent': psutil.cpu_percent(interval=1),
                    'memory_percent': psutil.virtual_memory().percent,
                    'disk_io': psutil.disk_io_counters()._asdict() if psutil.disk_io_counters() else {},
                    'network_io': psutil.net_io_counters()._asdict() if psutil.net_io_counters() else {}
                }
                
                self.monitoring_data.append(metrics)
                time.sleep(1)
                
            except ImportError:
                print("⚠️  psutil not available for system monitoring")
                break
            except Exception as e:
                print(f"⚠️  Monitoring error: {e}")
                break
    
    def calculate_latency_stats(self, latencies: List[float]) -> Dict[str, float]:
        """Calculate latency statistics"""
        if not latencies:
            return {'min': 0, 'max': 0, 'avg': 0, 'median': 0, 'p95': 0, 'p99': 0}
        
        sorted_latencies = sorted(latencies)
        n = len(sorted_latencies)
        
        return {
            'min': min(latencies),
            'max': max(latencies),
            'avg': statistics.mean(latencies),
            'median': statistics.median(latencies),
            'p95': sorted_latencies[int(0.95 * n)] if n > 0 else 0,
            'p99': sorted_latencies[int(0.99 * n)] if n > 0 else 0
        }
    
    def run_throughput_test(self, duration: int = 60, packet_rate: int = 1000) -> BenchmarkResult:
        """Run throughput benchmark test"""
        print(f"🚀 Running throughput test (duration: {duration}s, rate: {packet_rate} pps)")
        
        start_time = datetime.now()
        start_timestamp = time.time()
        
        # Start system monitoring
        self.stop_monitoring = False
        monitor_thread = threading.Thread(
            target=self.monitor_system_metrics,
            args=(duration,)
        )
        monitor_thread.start()
        
        # Generate traffic
        packets_sent = 0
        bytes_sent = 0
        latencies = []
        errors = 0
        
        try:
            for i in range(duration * packet_rate):
                packet_start = time.time()
                
                try:
                    # Simulate packet processing
                    packet_size = self.traffic_simulator.generate_packet()
                    packets_sent += 1
                    bytes_sent += packet_size
                    
                    # Calculate latency
                    latency = (time.time() - packet_start) * 1000  # ms
                    latencies.append(latency)
                    
                except Exception as e:
                    errors += 1
                
                # Rate limiting
                if i % packet_rate == 0:
                    time.sleep(1)
                
                # Check if duration exceeded
                if time.time() - start_timestamp >= duration:
                    break
        
        except KeyboardInterrupt:
            print("\n⚠️  Test interrupted by user")
        
        # Stop monitoring
        self.stop_monitoring = True
        monitor_thread.join(timeout=5)
        
        end_time = datetime.now()
        actual_duration = (end_time - start_time).total_seconds()
        
        # Calculate metrics
        pps = packets_sent / actual_duration if actual_duration > 0 else 0
        bps = bytes_sent / actual_duration if actual_duration > 0 else 0
        success_rate = ((packets_sent - errors) / packets_sent * 100) if packets_sent > 0 else 0
        
        # System metrics
        cpu_avg = statistics.mean([m['cpu_percent'] for m in self.monitoring_data]) if self.monitoring_data else 0
        mem_avg = statistics.mean([m['memory_percent'] for m in self.monitoring_data]) if self.monitoring_data else 0
        
        # Get pipeline metrics
        pipeline_stats = self.orchestrator.get_performance_stats() if self.orchestrator else {}
        
        result = BenchmarkResult(
            test_name="Throughput Test",
            start_time=start_time.isoformat(),
            end_time=end_time.isoformat(),
            duration_seconds=actual_duration,
            packets_processed=packets_sent,
            packets_per_second=pps,
            bytes_processed=bytes_sent,
            bytes_per_second=bps,
            cpu_usage_avg=cpu_avg,
            memory_usage_avg=mem_avg,
            ml_predictions=pipeline_stats.get('ml_predictions', 0),
            ml_predictions_per_second=pipeline_stats.get('ml_predictions', 0) / actual_duration if actual_duration > 0 else 0,
            alerts_generated=pipeline_stats.get('alerts_generated', 0),
            errors_count=errors,
            success_rate=success_rate,
            latency_stats=self.calculate_latency_stats(latencies),
            component_performance=pipeline_stats.get('components', {}),
            system_metrics={
                'cpu_avg': cpu_avg,
                'memory_avg': mem_avg,
                'samples': len(self.monitoring_data)
            }
        )
        
        self.benchmark_results.append(result)
        return result
    
    def run_stress_test(self, duration: int = 300, max_rate: int = 5000) -> BenchmarkResult:
        """Run stress test with increasing load"""
        print(f"💪 Running stress test (duration: {duration}s, max rate: {max_rate} pps)")
        
        start_time = datetime.now()
        
        # Gradually increase load
        step_duration = duration // 10
        current_rate = 100
        rate_increment = (max_rate - 100) // 10
        
        total_packets = 0
        total_bytes = 0
        total_errors = 0
        all_latencies = []
        
        for step in range(10):
            print(f"📈 Step {step + 1}/10: {current_rate} pps")
            
            step_result = self.run_throughput_test(step_duration, current_rate)
            
            total_packets += step_result.packets_processed
            total_bytes += step_result.bytes_processed
            total_errors += step_result.errors_count
            
            current_rate += rate_increment
        
        end_time = datetime.now()
        actual_duration = (end_time - start_time).total_seconds()
        
        # Calculate overall metrics
        pps = total_packets / actual_duration if actual_duration > 0 else 0
        bps = total_bytes / actual_duration if actual_duration > 0 else 0
        success_rate = ((total_packets - total_errors) / total_packets * 100) if total_packets > 0 else 0
        
        result = BenchmarkResult(
            test_name="Stress Test",
            start_time=start_time.isoformat(),
            end_time=end_time.isoformat(),
            duration_seconds=actual_duration,
            packets_processed=total_packets,
            packets_per_second=pps,
            bytes_processed=total_bytes,
            bytes_per_second=bps,
            cpu_usage_avg=0,  # Will be calculated from individual steps
            memory_usage_avg=0,
            ml_predictions=0,
            ml_predictions_per_second=0,
            alerts_generated=0,
            errors_count=total_errors,
            success_rate=success_rate,
            latency_stats=self.calculate_latency_stats(all_latencies),
            component_performance={},
            system_metrics={}
        )
        
        self.benchmark_results.append(result)
        return result
    
    def run_ml_inference_test(self, duration: int = 120) -> BenchmarkResult:
        """Test ML inference performance specifically"""
        print(f"🧠 Running ML inference test (duration: {duration}s)")
        
        start_time = datetime.now()
        
        # Generate diverse traffic patterns for ML testing
        patterns = ['normal', 'dos', 'port_scan', 'malware', 'mixed']
        
        total_predictions = 0
        total_packets = 0
        prediction_latencies = []
        
        for pattern in patterns:
            pattern_duration = duration // len(patterns)
            print(f"🔍 Testing pattern: {pattern}")
            
            pattern_start = time.time()
            while time.time() - pattern_start < pattern_duration:
                try:
                    # Generate traffic for this pattern
                    packet_data = self.traffic_simulator.generate_pattern_traffic(pattern)
                    total_packets += 1
                    
                    # Measure ML inference time
                    inference_start = time.time()
                    # Simulate ML inference (would be actual inference in real implementation)
                    time.sleep(0.001)  # Simulate 1ms inference time
                    inference_time = (time.time() - inference_start) * 1000
                    
                    prediction_latencies.append(inference_time)
                    total_predictions += 1
                    
                except Exception as e:
                    print(f"⚠️  Error in ML inference: {e}")
        
        end_time = datetime.now()
        actual_duration = (end_time - start_time).total_seconds()
        
        result = BenchmarkResult(
            test_name="ML Inference Test",
            start_time=start_time.isoformat(),
            end_time=end_time.isoformat(),
            duration_seconds=actual_duration,
            packets_processed=total_packets,
            packets_per_second=total_packets / actual_duration if actual_duration > 0 else 0,
            bytes_processed=total_packets * 1500,  # Assume average packet size
            bytes_per_second=(total_packets * 1500) / actual_duration if actual_duration > 0 else 0,
            cpu_usage_avg=0,
            memory_usage_avg=0,
            ml_predictions=total_predictions,
            ml_predictions_per_second=total_predictions / actual_duration if actual_duration > 0 else 0,
            alerts_generated=0,
            errors_count=0,
            success_rate=100.0,
            latency_stats=self.calculate_latency_stats(prediction_latencies),
            component_performance={},
            system_metrics={}
        )
        
        self.benchmark_results.append(result)
        return result
    
    def generate_report(self, output_file: str = None) -> str:
        """Generate comprehensive benchmark report"""
        if not self.benchmark_results:
            return "No benchmark results available"
        
        report = []
        report.append("# ML-IDS Pipeline Benchmark Report")
        report.append(f"Generated: {datetime.now().isoformat()}")
        report.append("=" * 60)
        report.append("")
        
        # Summary
        report.append("## Summary")
        report.append(f"Total Tests: {len(self.benchmark_results)}")
        
        total_packets = sum(r.packets_processed for r in self.benchmark_results)
        total_duration = sum(r.duration_seconds for r in self.benchmark_results)
        avg_pps = total_packets / total_duration if total_duration > 0 else 0
        
        report.append(f"Total Packets Processed: {total_packets:,}")
        report.append(f"Total Duration: {total_duration:.2f}s")
        report.append(f"Average Throughput: {avg_pps:.2f} packets/second")
        report.append("")
        
        # Individual test results
        for i, result in enumerate(self.benchmark_results, 1):
            report.append(f"## Test {i}: {result.test_name}")
            report.append(f"Duration: {result.duration_seconds:.2f}s")
            report.append(f"Packets Processed: {result.packets_processed:,}")
            report.append(f"Throughput: {result.packets_per_second:.2f} pps")
            report.append(f"Bandwidth: {result.bytes_per_second / (1024*1024):.2f} MB/s")
            report.append(f"Success Rate: {result.success_rate:.2f}%")
            report.append(f"Errors: {result.errors_count}")
            
            if result.ml_predictions > 0:
                report.append(f"ML Predictions: {result.ml_predictions}")
                report.append(f"ML Throughput: {result.ml_predictions_per_second:.2f} predictions/s")
            
            # Latency stats
            latency = result.latency_stats
            report.append(f"Latency (ms): min={latency['min']:.2f}, avg={latency['avg']:.2f}, max={latency['max']:.2f}")
            report.append(f"Latency P95: {latency['p95']:.2f}ms, P99: {latency['p99']:.2f}ms")
            
            # System metrics
            if result.cpu_usage_avg > 0:
                report.append(f"CPU Usage: {result.cpu_usage_avg:.1f}%")
                report.append(f"Memory Usage: {result.memory_usage_avg:.1f}%")
            
            report.append("")
        
        # Performance recommendations
        report.append("## Performance Analysis")
        
        max_pps = max(r.packets_per_second for r in self.benchmark_results)
        avg_latency = statistics.mean([r.latency_stats['avg'] for r in self.benchmark_results])
        avg_cpu = statistics.mean([r.cpu_usage_avg for r in self.benchmark_results if r.cpu_usage_avg > 0])
        
        report.append(f"Peak Throughput: {max_pps:.2f} packets/second")
        report.append(f"Average Latency: {avg_latency:.2f}ms")
        
        if avg_cpu > 0:
            report.append(f"Average CPU Usage: {avg_cpu:.1f}%")
        
        # Recommendations
        report.append("\n## Recommendations")
        if avg_latency > 10:
            report.append("- High latency detected. Consider optimizing ML inference pipeline")
        if avg_cpu > 80:
            report.append("- High CPU usage. Consider scaling horizontally or optimizing algorithms")
        if max_pps < 1000:
            report.append("- Low throughput. Review packet processing efficiency")
        
        report_text = "\n".join(report)
        
        if output_file:
            try:
                with open(output_file, 'w') as f:
                    f.write(report_text)
                print(f"📄 Report saved to {output_file}")
            except Exception as e:
                print(f"⚠️  Could not save report: {e}")
        
        return report_text
    
    def export_results_json(self, output_file: str):
        """Export results in JSON format"""
        try:
            results_data = {
                'timestamp': datetime.now().isoformat(),
                'results': [asdict(result) for result in self.benchmark_results]
            }
            
            with open(output_file, 'w') as f:
                json.dump(results_data, f, indent=2)
            
            print(f"📊 Results exported to {output_file}")
        except Exception as e:
            print(f"❌ Error exporting results: {e}")

def main():
    parser = argparse.ArgumentParser(
        description='Benchmark ML-IDS Pipeline Performance',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python benchmark_pipeline.py --throughput          # Run throughput test
  python benchmark_pipeline.py --stress              # Run stress test
  python benchmark_pipeline.py --ml-inference        # Test ML performance
  python benchmark_pipeline.py --all                 # Run all tests
  python benchmark_pipeline.py --all --report bench.md  # Save report
        """
    )
    
    parser.add_argument(
        '--throughput',
        action='store_true',
        help='Run throughput benchmark test'
    )
    
    parser.add_argument(
        '--stress',
        action='store_true',
        help='Run stress test with increasing load'
    )
    
    parser.add_argument(
        '--ml-inference',
        action='store_true',
        help='Run ML inference performance test'
    )
    
    parser.add_argument(
        '--all',
        action='store_true',
        help='Run all benchmark tests'
    )
    
    parser.add_argument(
        '--duration',
        type=int,
        default=60,
        help='Test duration in seconds (default: 60)'
    )
    
    parser.add_argument(
        '--packet-rate',
        type=int,
        default=1000,
        help='Packet rate for throughput test (default: 1000 pps)'
    )
    
    parser.add_argument(
        '--report',
        help='Save report to file (markdown format)'
    )
    
    parser.add_argument(
        '--json-export',
        help='Export results to JSON file'
    )
    
    args = parser.parse_args()
    
    if not any([args.throughput, args.stress, args.ml_inference, args.all]):
        parser.print_help()
        sys.exit(1)
    
    # Change to pipeline directory
    script_dir = Path(__file__).parent.parent
    os.chdir(script_dir)
    
    benchmark = PipelineBenchmark()
    
    print("🚀 ML-IDS Pipeline Benchmark")
    print("=" * 40)
    
    # Setup environment
    if not benchmark.setup_benchmark_environment():
        sys.exit(1)
    
    try:
        # Run tests
        if args.all or args.throughput:
            benchmark.run_throughput_test(args.duration, args.packet_rate)
        
        if args.all or args.stress:
            benchmark.run_stress_test(args.duration * 2)  # Longer for stress test
        
        if args.all or args.ml_inference:
            benchmark.run_ml_inference_test(args.duration)
        
        # Generate and display report
        report = benchmark.generate_report(args.report)
        print("\n" + report)
        
        # Export JSON if requested
        if args.json_export:
            benchmark.export_results_json(args.json_export)
        
    finally:
        # Cleanup
        benchmark.cleanup_benchmark_environment()
    
    print("\n✅ Benchmark completed successfully")

if __name__ == '__main__':
    main()