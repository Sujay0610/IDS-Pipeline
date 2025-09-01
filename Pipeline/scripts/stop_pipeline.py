#!/usr/bin/env python3
"""
ML-IDS Pipeline Stop Script

This script provides a safe and graceful way to stop the ML-IDS pipeline
and all its components.
"""

import argparse
import sys
import os
import signal
import time
import json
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

class PipelineStopper:
    """Handles graceful pipeline shutdown"""
    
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
    
    def find_pipeline_processes(self) -> List[Dict[str, Any]]:
        """Find running pipeline processes"""
        processes = []
        
        try:
            import psutil
            
            # Look for Python processes running pipeline components
            pipeline_keywords = [
                'pipeline_orchestrator',
                'dpdk_ingestion',
                'suricata_processor',
                'kafka_streaming',
                'ml_inference_engine',
                'intrusion_detection',
                'start_pipeline.py',
                'dashboard.py'
            ]
            
            for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
                try:
                    cmdline = ' '.join(proc.info['cmdline'] or [])
                    if any(keyword in cmdline.lower() for keyword in pipeline_keywords):
                        processes.append({
                            'pid': proc.info['pid'],
                            'name': proc.info['name'],
                            'cmdline': cmdline
                        })
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
                    
        except ImportError:
            print("⚠️  psutil not available - cannot detect running processes")
        except Exception as e:
            print(f"⚠️  Error detecting processes: {e}")
        
        return processes
    
    def stop_process_by_pid(self, pid: int, name: str = "", timeout: int = 10) -> bool:
        """Stop a process by PID with timeout"""
        try:
            import psutil
            
            proc = psutil.Process(pid)
            proc_name = name or proc.name()
            
            print(f"🛑 Stopping {proc_name} (PID: {pid})...")
            
            # Try graceful termination first
            proc.terminate()
            
            # Wait for process to terminate
            try:
                proc.wait(timeout=timeout)
                print(f"✅ {proc_name} stopped gracefully")
                return True
            except psutil.TimeoutExpired:
                print(f"⚠️  {proc_name} did not stop gracefully, forcing...")
                proc.kill()
                proc.wait(timeout=5)
                print(f"✅ {proc_name} force stopped")
                return True
                
        except ImportError:
            print("❌ psutil not available - cannot stop processes")
            return False
        except psutil.NoSuchProcess:
            print(f"✅ Process {pid} already stopped")
            return True
        except Exception as e:
            print(f"❌ Error stopping process {pid}: {e}")
            return False
    
    def stop_pipeline_gracefully(self, force: bool = False, timeout: int = 30) -> bool:
        """Stop pipeline using orchestrator"""
        print("🛑 Attempting graceful pipeline shutdown...")
        
        try:
            # Load configuration
            config = self.load_config()
            if not config:
                print("⚠️  No configuration found, cannot use orchestrator")
                return False
            
            # Initialize orchestrator
            self.orchestrator = PipelineOrchestrator(config)
            
            # Check if pipeline is running
            status = self.orchestrator.get_status()
            if status.get('status') != 'Running':
                print(f"ℹ️  Pipeline status: {status.get('status', 'Unknown')}")
                return True
            
            # Stop performance monitoring if running
            try:
                self.performance_monitor = PerformanceMonitor(config)
                self.performance_monitor.stop_monitoring()
                print("✅ Performance monitoring stopped")
            except Exception as e:
                print(f"⚠️  Could not stop performance monitor: {e}")
            
            # Stop pipeline components
            print("🔧 Stopping pipeline components...")
            success = self.orchestrator.stop_pipeline()
            
            if success:
                print("✅ Pipeline stopped gracefully")
                return True
            else:
                print("❌ Failed to stop pipeline gracefully")
                if force:
                    print("🔨 Attempting force stop...")
                    return self.force_stop_pipeline()
                return False
                
        except Exception as e:
            print(f"❌ Error during graceful shutdown: {e}")
            if force:
                print("🔨 Attempting force stop...")
                return self.force_stop_pipeline()
            return False
    
    def force_stop_pipeline(self) -> bool:
        """Force stop all pipeline processes"""
        print("🔨 Force stopping pipeline processes...")
        
        # Find and stop all pipeline processes
        processes = self.find_pipeline_processes()
        
        if not processes:
            print("ℹ️  No pipeline processes found")
            return True
        
        print(f"🔍 Found {len(processes)} pipeline processes")
        
        success_count = 0
        for proc in processes:
            if self.stop_process_by_pid(proc['pid'], proc['name']):
                success_count += 1
        
        if success_count == len(processes):
            print("✅ All pipeline processes stopped")
            return True
        else:
            print(f"⚠️  Stopped {success_count}/{len(processes)} processes")
            return False
    
    def cleanup_resources(self):
        """Clean up temporary files and resources"""
        print("🧹 Cleaning up resources...")
        
        cleanup_files = [
            'pipeline.pid',
            'orchestrator.lock',
            'temp_traffic.pcap',
            '.pipeline_state'
        ]
        
        cleaned = 0
        for file_path in cleanup_files:
            try:
                if os.path.exists(file_path):
                    os.remove(file_path)
                    print(f"🗑️  Removed {file_path}")
                    cleaned += 1
            except Exception as e:
                print(f"⚠️  Could not remove {file_path}: {e}")
        
        # Clean up log files if requested
        log_files = [
            'traffic_pipeline.log',
            'pipeline.log',
            'ml_inference.log',
            'intrusion_detection.log'
        ]
        
        print(f"✅ Cleaned up {cleaned} temporary files")
    
    def stop_pipeline(self, 
                     force: bool = False, 
                     cleanup: bool = False,
                     timeout: int = 30) -> bool:
        """Main pipeline stop function"""
        
        print("🛑 ML-IDS Pipeline Shutdown")
        print("="*40)
        print(f"⏰ Timestamp: {datetime.now().isoformat()}")
        print(f"🔨 Force Mode: {'Enabled' if force else 'Disabled'}")
        print(f"🧹 Cleanup: {'Enabled' if cleanup else 'Disabled'}")
        print(f"⏱️  Timeout: {timeout}s")
        print("="*40)
        
        success = False
        
        if not force:
            # Try graceful shutdown first
            success = self.stop_pipeline_gracefully(force=False, timeout=timeout)
        
        if not success or force:
            # Force stop if graceful failed or force requested
            success = self.force_stop_pipeline()
        
        # Cleanup if requested
        if cleanup:
            self.cleanup_resources()
        
        # Final status check
        time.sleep(2)  # Give processes time to fully stop
        remaining_processes = self.find_pipeline_processes()
        
        if remaining_processes:
            print(f"⚠️  Warning: {len(remaining_processes)} processes still running:")
            for proc in remaining_processes:
                print(f"   - PID {proc['pid']}: {proc['name']}")
            success = False
        
        print("\n" + "="*40)
        if success:
            print("✅ Pipeline shutdown completed successfully")
        else:
            print("❌ Pipeline shutdown completed with warnings")
        print("="*40)
        
        return success

def main():
    parser = argparse.ArgumentParser(
        description='Stop ML-IDS Pipeline',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python stop_pipeline.py                    # Graceful shutdown
  python stop_pipeline.py --force            # Force stop all processes
  python stop_pipeline.py --cleanup          # Stop and cleanup temp files
  python stop_pipeline.py --timeout 60       # Custom timeout
        """
    )
    
    parser.add_argument(
        '--force',
        action='store_true',
        help='Force stop all pipeline processes without graceful shutdown'
    )
    
    parser.add_argument(
        '--cleanup',
        action='store_true',
        help='Clean up temporary files and resources after stopping'
    )
    
    parser.add_argument(
        '--timeout',
        type=int,
        default=30,
        help='Timeout for graceful shutdown in seconds (default: 30)'
    )
    
    parser.add_argument(
        '--list-processes',
        action='store_true',
        help='List running pipeline processes and exit'
    )
    
    parser.add_argument(
        '--kill-pid',
        type=int,
        help='Kill specific process by PID'
    )
    
    args = parser.parse_args()
    
    # Change to pipeline directory
    script_dir = Path(__file__).parent.parent
    os.chdir(script_dir)
    
    stopper = PipelineStopper()
    
    if args.list_processes:
        processes = stopper.find_pipeline_processes()
        if processes:
            print("🔍 Running Pipeline Processes:")
            print("-" * 40)
            for proc in processes:
                print(f"PID {proc['pid']}: {proc['name']}")
                print(f"  Command: {proc['cmdline'][:80]}...")
                print()
        else:
            print("ℹ️  No pipeline processes found")
        return
    
    if args.kill_pid:
        success = stopper.stop_process_by_pid(args.kill_pid)
        sys.exit(0 if success else 1)
    
    # Stop pipeline
    success = stopper.stop_pipeline(
        force=args.force,
        cleanup=args.cleanup,
        timeout=args.timeout
    )
    
    sys.exit(0 if success else 1)

if __name__ == '__main__':
    main()