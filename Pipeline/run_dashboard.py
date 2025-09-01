#!/usr/bin/env python3
"""
ML-IDS Dashboard Launcher

Simple script to launch the Streamlit dashboard with proper configuration.
"""

import subprocess
import sys
import os
import argparse
from pathlib import Path

def check_dependencies():
    """Check if required dependencies are installed"""
    required_packages = [
        'streamlit',
        'plotly',
        'pandas',
        'psutil'
    ]
    
    missing_packages = []
    
    for package in required_packages:
        try:
            __import__(package)
        except ImportError:
            missing_packages.append(package)
    
    if missing_packages:
        print(f"Missing required packages: {', '.join(missing_packages)}")
        print("Installing missing packages...")
        
        for package in missing_packages:
            try:
                subprocess.check_call([sys.executable, '-m', 'pip', 'install', package])
                print(f"✅ Installed {package}")
            except subprocess.CalledProcessError:
                print(f"❌ Failed to install {package}")
                return False
    
    return True

def launch_dashboard(port=8501, host='localhost', debug=False):
    """Launch the Streamlit dashboard"""
    
    # Change to the Pipeline directory
    script_dir = Path(__file__).parent
    os.chdir(script_dir)
    
    # Streamlit command
    cmd = [
        sys.executable, '-m', 'streamlit', 'run', 'dashboard.py',
        '--server.port', str(port),
        '--server.address', host,
        '--server.headless', 'true' if not debug else 'false',
        '--browser.gatherUsageStats', 'false'
    ]
    
    if debug:
        cmd.extend(['--logger.level', 'debug'])
    
    print(f"🚀 Starting ML-IDS Dashboard...")
    print(f"📍 URL: http://{host}:{port}")
    print(f"📁 Working Directory: {script_dir}")
    print(f"🔧 Command: {' '.join(cmd)}")
    print("\n" + "="*50)
    print("Dashboard is starting...")
    print("Press Ctrl+C to stop the dashboard")
    print("="*50 + "\n")
    
    try:
        subprocess.run(cmd)
    except KeyboardInterrupt:
        print("\n🛑 Dashboard stopped by user")
    except Exception as e:
        print(f"❌ Error starting dashboard: {e}")
        return False
    
    return True

def main():
    parser = argparse.ArgumentParser(description='Launch ML-IDS Streamlit Dashboard')
    parser.add_argument('--port', type=int, default=8501, help='Port to run dashboard on (default: 8501)')
    parser.add_argument('--host', default='localhost', help='Host to bind to (default: localhost)')
    parser.add_argument('--debug', action='store_true', help='Enable debug mode')
    parser.add_argument('--check-deps', action='store_true', help='Only check dependencies')
    
    args = parser.parse_args()
    
    print("🛡️ ML-IDS Dashboard Launcher")
    print("="*40)
    
    # Check dependencies
    print("🔍 Checking dependencies...")
    if not check_dependencies():
        print("❌ Dependency check failed")
        sys.exit(1)
    
    print("✅ All dependencies satisfied")
    
    if args.check_deps:
        print("✅ Dependency check complete")
        return
    
    # Launch dashboard
    success = launch_dashboard(args.port, args.host, args.debug)
    
    if not success:
        sys.exit(1)

if __name__ == '__main__':
    main()