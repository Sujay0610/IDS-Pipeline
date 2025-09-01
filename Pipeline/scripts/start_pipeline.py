#!/usr/bin/env python3
"""
ML-IDS Pipeline Startup Script

This script provides a convenient way to start the ML-IDS pipeline with various
configuration options and environments.
"""

import argparse
import sys
import os
import subprocess
import time
import json
from pathlib import Path
from typing import Optional, Dict, Any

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

class PipelineStarter:
    """Handles pipeline startup with various options"""
    
    def __init__(self):
        self.config_manager = ConfigManager()
        self.orchestrator = None
        self.performance_monitor = None
        
    def load_environment_config(self, environment: str) -> Dict[str, Any]:
        """Load configuration for specific environment"""
        config_files = {
            'development': 'config_dev.json',
            'testing': 'config_test.json',
            'production': 'config_prod.json'
        }
        
        config_file = config_files.get(environment, 'config.json')
        
        try:
            if os.path.exists(config_file):
                return self.config_manager.load_config(config_file)
            else:
                print(f"⚠️  Configuration file {config_file} not found, using default")
                return self.config_manager.create_default_config()
        except Exception as e:
            print(f"❌ Error loading configuration: {e}")
            return self.config_manager.create_default_config()
    
    def check_prerequisites(self) -> bool:
        """Check if all prerequisites are met"""
        print("🔍 Checking prerequisites...")
        
        # Check Python version
        if sys.version_info < (3, 8):
            print("❌ Python 3.8+ required")
            return False
        
        # Check if model file exists
        model_path = "intrusion_detection_model.joblib"
        if not os.path.exists(model_path):
            print(f"❌ ML model not found: {model_path}")
            return False
        
        # Check if configuration is valid
        try:
            config = self.config_manager.load_config()
            if not self.config_manager.validator.validate_config(config):
                print("❌ Invalid configuration")
                return False
        except Exception as e:
            print(f"❌ Configuration error: {e}")
            return False
        
        print("✅ Prerequisites check passed")
        return True
    
    def start_pipeline(self, 
                      environment: str = 'development',
                      simulate: bool = False,
                      monitor: bool = False,
                      config_file: Optional[str] = None) -> bool:
        """Start the pipeline with specified options"""
        
        print(f"🚀 Starting ML-IDS Pipeline...")
        print(f"📍 Environment: {environment}")
        print(f"🎭 Simulation Mode: {'Enabled' if simulate else 'Disabled'}")
        print(f"📊 Performance Monitoring: {'Enabled' if monitor else 'Disabled'}")
        print("="*50)
        
        # Check prerequisites
        if not self.check_prerequisites():
            return False
        
        try:
            # Load configuration
            if config_file:
                config = self.config_manager.load_config(config_file)
            else:
                config = self.load_environment_config(environment)
            
            # Initialize orchestrator
            self.orchestrator = PipelineOrchestrator(config)
            
            # Start performance monitoring if requested
            if monitor:
                print("📊 Starting performance monitor...")
                self.performance_monitor = PerformanceMonitor(config)
                self.performance_monitor.start_monitoring()
            
            # Start pipeline
            print("🔧 Initializing pipeline components...")
            success = self.orchestrator.start_pipeline(simulate_mode=simulate)
            
            if success:
                print("✅ Pipeline started successfully!")
                print(f"📍 Status: {self.orchestrator.get_status()}")
                
                if simulate:
                    print("🎭 Running in simulation mode - generating test traffic")
                
                print("\n" + "="*50)
                print("Pipeline is running. Press Ctrl+C to stop.")
                print("="*50)
                
                # Keep running until interrupted
                try:
                    while True:
                        time.sleep(10)
                        status = self.orchestrator.get_status()
                        if status.get('status') != 'Running':
                            print(f"⚠️  Pipeline status changed: {status}")
                            break
                except KeyboardInterrupt:
                    print("\n🛑 Shutdown requested by user")
                    self.stop_pipeline()
                
                return True
            else:
                print("❌ Failed to start pipeline")
                return False
                
        except Exception as e:
            print(f"❌ Error starting pipeline: {e}")
            return False
    
    def stop_pipeline(self):
        """Stop the pipeline gracefully"""
        print("🛑 Stopping pipeline...")
        
        if self.performance_monitor:
            print("📊 Stopping performance monitor...")
            self.performance_monitor.stop_monitoring()
        
        if self.orchestrator:
            print("🔧 Stopping pipeline components...")
            self.orchestrator.stop_pipeline()
        
        print("✅ Pipeline stopped successfully")

def main():
    parser = argparse.ArgumentParser(
        description='Start ML-IDS Pipeline',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python start_pipeline.py                           # Start with default settings
  python start_pipeline.py --environment production  # Start in production mode
  python start_pipeline.py --simulate               # Start with traffic simulation
  python start_pipeline.py --monitor                # Start with performance monitoring
  python start_pipeline.py --config custom.json     # Start with custom config
        """
    )
    
    parser.add_argument(
        '--environment', 
        choices=['development', 'testing', 'production'],
        default='development',
        help='Environment to run in (default: development)'
    )
    
    parser.add_argument(
        '--simulate',
        action='store_true',
        help='Run in simulation mode with generated traffic'
    )
    
    parser.add_argument(
        '--monitor',
        action='store_true',
        help='Enable performance monitoring'
    )
    
    parser.add_argument(
        '--config',
        help='Path to custom configuration file'
    )
    
    parser.add_argument(
        '--check-only',
        action='store_true',
        help='Only check prerequisites, do not start pipeline'
    )
    
    args = parser.parse_args()
    
    # Change to pipeline directory
    script_dir = Path(__file__).parent.parent
    os.chdir(script_dir)
    
    starter = PipelineStarter()
    
    if args.check_only:
        success = starter.check_prerequisites()
        sys.exit(0 if success else 1)
    
    success = starter.start_pipeline(
        environment=args.environment,
        simulate=args.simulate,
        monitor=args.monitor,
        config_file=args.config
    )
    
    sys.exit(0 if success else 1)

if __name__ == '__main__':
    main()