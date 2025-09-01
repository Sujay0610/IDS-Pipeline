#!/usr/bin/env python3
"""
ML-IDS Pipeline Status Checker

This script provides detailed status information about the ML-IDS pipeline
components and overall system health.
"""

import argparse
import sys
import os
import json
import time
from pathlib import Path
from datetime import datetime
from typing import Dict, Any, List

# Add parent directory to path for imports
sys.path.append(str(Path(__file__).parent.parent))

try:
    from pipeline_orchestrator import PipelineOrchestrator
    from config_manager import ConfigManager
    from performance_monitor import PerformanceMonitor
except ImportError as e:
    print(f"❌ Failed to import pipeline components: {e}")
    print("Make sure you're running from the Pipeline directory")
    sys.exit(1)

class PipelineStatusChecker:
    """Handles pipeline status checking and reporting"""
    
    def __init__(self):
        self.config_manager = ConfigManager()
        self.orchestrator = None
        self.performance_monitor = None
        
    def load_config(self) -> Dict[str, Any]:
        """Load pipeline configuration"""
        try:
            return self.config_manager.load_config()
        except Exception as e:
            print(f"⚠️  Warning: Could not load config: {e}")
            return {}
    
    def check_component_status(self, component_name: str) -> Dict[str, Any]:
        """Check status of individual component"""
        status = {
            'name': component_name,
            'status': 'Unknown',
            'health': 'Unknown',
            'details': {},
            'last_check': datetime.now().isoformat()
        }
        
        try:
            if self.orchestrator:
                component_status = self.orchestrator.get_component_status(component_name)
                status.update(component_status)
            else:
                status['status'] = 'Not Initialized'
                status['health'] = 'Warning'
        except Exception as e:
            status['status'] = 'Error'
            status['health'] = 'Critical'
            status['details']['error'] = str(e)
        
        return status
    
    def get_system_metrics(self) -> Dict[str, Any]:
        """Get system performance metrics"""
        metrics = {
            'timestamp': datetime.now().isoformat(),
            'cpu_usage': 'N/A',
            'memory_usage': 'N/A',
            'disk_usage': 'N/A',
            'network_stats': 'N/A'
        }
        
        try:
            import psutil
            
            # CPU usage
            metrics['cpu_usage'] = f"{psutil.cpu_percent(interval=1):.1f}%"
            
            # Memory usage
            memory = psutil.virtual_memory()
            metrics['memory_usage'] = f"{memory.percent:.1f}% ({memory.used // (1024**3):.1f}GB / {memory.total // (1024**3):.1f}GB)"
            
            # Disk usage
            disk = psutil.disk_usage('/')
            metrics['disk_usage'] = f"{disk.percent:.1f}% ({disk.used // (1024**3):.1f}GB / {disk.total // (1024**3):.1f}GB)"
            
            # Network stats
            net_io = psutil.net_io_counters()
            metrics['network_stats'] = {
                'bytes_sent': f"{net_io.bytes_sent // (1024**2):.1f}MB",
                'bytes_recv': f"{net_io.bytes_recv // (1024**2):.1f}MB",
                'packets_sent': net_io.packets_sent,
                'packets_recv': net_io.packets_recv
            }
            
        except ImportError:
            metrics['note'] = 'psutil not available - install for detailed metrics'
        except Exception as e:
            metrics['error'] = str(e)
        
        return metrics
    
    def get_pipeline_logs(self, lines: int = 50) -> List[str]:
        """Get recent pipeline logs"""
        log_files = [
            'traffic_pipeline.log',
            'pipeline.log',
            'ml_inference.log',
            'intrusion_detection.log'
        ]
        
        logs = []
        for log_file in log_files:
            if os.path.exists(log_file):
                try:
                    with open(log_file, 'r') as f:
                        file_logs = f.readlines()
                        if file_logs:
                            logs.append(f"\n=== {log_file} (last {min(lines, len(file_logs))} lines) ===")
                            logs.extend(file_logs[-lines:])
                except Exception as e:
                    logs.append(f"Error reading {log_file}: {e}")
        
        return logs
    
    def check_pipeline_health(self) -> Dict[str, Any]:
        """Comprehensive pipeline health check"""
        health_report = {
            'timestamp': datetime.now().isoformat(),
            'overall_status': 'Unknown',
            'components': {},
            'system_metrics': {},
            'configuration': {},
            'alerts': []
        }
        
        try:
            # Load configuration
            config = self.load_config()
            health_report['configuration'] = {
                'loaded': bool(config),
                'environment': config.get('environment', 'Unknown'),
                'simulation_mode': config.get('simulation_mode', False)
            }
            
            # Initialize orchestrator if possible
            if config:
                try:
                    self.orchestrator = PipelineOrchestrator(config)
                    pipeline_status = self.orchestrator.get_status()
                    health_report['overall_status'] = pipeline_status.get('status', 'Unknown')
                except Exception as e:
                    health_report['alerts'].append(f"Failed to initialize orchestrator: {e}")
            
            # Check individual components
            components = [
                'dpdk_ingestion',
                'suricata_processor', 
                'kafka_streaming',
                'ml_inference_engine',
                'intrusion_detection_system'
            ]
            
            for component in components:
                health_report['components'][component] = self.check_component_status(component)
            
            # Get system metrics
            health_report['system_metrics'] = self.get_system_metrics()
            
            # Determine overall health
            component_statuses = [comp['health'] for comp in health_report['components'].values()]
            if 'Critical' in component_statuses:
                health_report['overall_health'] = 'Critical'
            elif 'Warning' in component_statuses:
                health_report['overall_health'] = 'Warning'
            elif all(status == 'Healthy' for status in component_statuses):
                health_report['overall_health'] = 'Healthy'
            else:
                health_report['overall_health'] = 'Unknown'
            
        except Exception as e:
            health_report['overall_status'] = 'Error'
            health_report['overall_health'] = 'Critical'
            health_report['alerts'].append(f"Health check failed: {e}")
        
        return health_report
    
    def print_status_summary(self, health_report: Dict[str, Any]):
        """Print a formatted status summary"""
        print("\n" + "="*60)
        print("🔍 ML-IDS Pipeline Status Report")
        print("="*60)
        
        # Overall status
        status_emoji = {
            'Running': '🟢',
            'Stopped': '🔴',
            'Starting': '🟡',
            'Error': '❌',
            'Unknown': '⚪'
        }
        
        health_emoji = {
            'Healthy': '✅',
            'Warning': '⚠️',
            'Critical': '❌',
            'Unknown': '❓'
        }
        
        overall_status = health_report.get('overall_status', 'Unknown')
        overall_health = health_report.get('overall_health', 'Unknown')
        
        print(f"📊 Overall Status: {status_emoji.get(overall_status, '❓')} {overall_status}")
        print(f"🏥 Overall Health: {health_emoji.get(overall_health, '❓')} {overall_health}")
        print(f"⏰ Last Check: {health_report['timestamp']}")
        
        # Configuration
        config = health_report.get('configuration', {})
        print(f"\n🔧 Configuration:")
        print(f"   Environment: {config.get('environment', 'Unknown')}")
        print(f"   Simulation Mode: {config.get('simulation_mode', 'Unknown')}")
        
        # Components
        print(f"\n🧩 Components:")
        for name, component in health_report.get('components', {}).items():
            status = component.get('status', 'Unknown')
            health = component.get('health', 'Unknown')
            print(f"   {name}: {status_emoji.get(status, '❓')} {status} | {health_emoji.get(health, '❓')} {health}")
        
        # System metrics
        metrics = health_report.get('system_metrics', {})
        if metrics:
            print(f"\n💻 System Metrics:")
            print(f"   CPU Usage: {metrics.get('cpu_usage', 'N/A')}")
            print(f"   Memory Usage: {metrics.get('memory_usage', 'N/A')}")
            print(f"   Disk Usage: {metrics.get('disk_usage', 'N/A')}")
        
        # Alerts
        alerts = health_report.get('alerts', [])
        if alerts:
            print(f"\n🚨 Alerts:")
            for alert in alerts:
                print(f"   ⚠️  {alert}")
        
        print("\n" + "="*60)
    
    def print_detailed_status(self, health_report: Dict[str, Any]):
        """Print detailed status information"""
        self.print_status_summary(health_report)
        
        # Detailed component information
        print("\n🔍 Detailed Component Status:")
        print("-" * 40)
        
        for name, component in health_report.get('components', {}).items():
            print(f"\n📦 {name.upper()}:")
            print(f"   Status: {component.get('status', 'Unknown')}")
            print(f"   Health: {component.get('health', 'Unknown')}")
            print(f"   Last Check: {component.get('last_check', 'Unknown')}")
            
            details = component.get('details', {})
            if details:
                print("   Details:")
                for key, value in details.items():
                    print(f"     {key}: {value}")
        
        # Network stats detail
        metrics = health_report.get('system_metrics', {})
        network_stats = metrics.get('network_stats')
        if isinstance(network_stats, dict):
            print(f"\n🌐 Network Statistics:")
            for key, value in network_stats.items():
                print(f"   {key}: {value}")
    
    def monitor_continuous(self, interval: int = 30):
        """Continuously monitor pipeline status"""
        print(f"🔄 Starting continuous monitoring (interval: {interval}s)")
        print("Press Ctrl+C to stop monitoring\n")
        
        try:
            while True:
                health_report = self.check_pipeline_health()
                
                # Clear screen (works on most terminals)
                os.system('cls' if os.name == 'nt' else 'clear')
                
                self.print_status_summary(health_report)
                
                print(f"\n⏱️  Next check in {interval} seconds...")
                time.sleep(interval)
                
        except KeyboardInterrupt:
            print("\n🛑 Monitoring stopped by user")

def main():
    parser = argparse.ArgumentParser(
        description='Check ML-IDS Pipeline Status',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python status_pipeline.py                    # Quick status check
  python status_pipeline.py --detailed         # Detailed status report
  python status_pipeline.py --monitor          # Continuous monitoring
  python status_pipeline.py --json             # JSON output
  python status_pipeline.py --logs             # Show recent logs
        """
    )
    
    parser.add_argument(
        '--detailed',
        action='store_true',
        help='Show detailed component information'
    )
    
    parser.add_argument(
        '--monitor',
        action='store_true',
        help='Continuously monitor pipeline status'
    )
    
    parser.add_argument(
        '--interval',
        type=int,
        default=30,
        help='Monitoring interval in seconds (default: 30)'
    )
    
    parser.add_argument(
        '--json',
        action='store_true',
        help='Output status in JSON format'
    )
    
    parser.add_argument(
        '--logs',
        action='store_true',
        help='Show recent pipeline logs'
    )
    
    parser.add_argument(
        '--log-lines',
        type=int,
        default=50,
        help='Number of log lines to show (default: 50)'
    )
    
    args = parser.parse_args()
    
    # Change to pipeline directory
    script_dir = Path(__file__).parent.parent
    os.chdir(script_dir)
    
    checker = PipelineStatusChecker()
    
    if args.logs:
        print("📋 Recent Pipeline Logs:")
        print("="*50)
        logs = checker.get_pipeline_logs(args.log_lines)
        for log_line in logs:
            print(log_line.rstrip())
        return
    
    if args.monitor:
        checker.monitor_continuous(args.interval)
        return
    
    # Get health report
    health_report = checker.check_pipeline_health()
    
    if args.json:
        print(json.dumps(health_report, indent=2))
    elif args.detailed:
        checker.print_detailed_status(health_report)
    else:
        checker.print_status_summary(health_report)
    
    # Exit with appropriate code
    overall_health = health_report.get('overall_health', 'Unknown')
    if overall_health == 'Critical':
        sys.exit(2)
    elif overall_health == 'Warning':
        sys.exit(1)
    else:
        sys.exit(0)

if __name__ == '__main__':
    main()