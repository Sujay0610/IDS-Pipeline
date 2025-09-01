#!/usr/bin/env python3
"""
ML-IDS Pipeline Streamlit Dashboard

A comprehensive web dashboard for monitoring the ML-based Intrusion Detection System.
Provides real-time visualization of:
- Pipeline deployment status
- ML inference details and metrics
- Security alerts and incidents
- System performance and health
"""

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import json
import sqlite3
import time
from datetime import datetime, timedelta
import psutil
import os
import sys
from typing import Dict, List, Any, Optional
import threading
import queue
from dataclasses import asdict

# Add Pipeline directory to path for imports
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

try:
    from pipeline_orchestrator import PipelineOrchestrator
    from performance_monitor import PerformanceMonitor
    from intrusion_detection_system import IntrusionDetectionSystem
    from ml_inference_engine import MLInferenceEngine
    from config_manager import ConfigManager
except ImportError as e:
    st.error(f"Failed to import pipeline components: {e}")
    st.stop()

class DashboardData:
    """Manages data collection and caching for the dashboard"""
    
    def __init__(self):
        self.config_manager = ConfigManager()
        self.performance_monitor = None
        self.pipeline_orchestrator = None
        self.data_cache = {}
        self.last_update = {}
        self.cache_duration = 5  # seconds
        
    def get_cached_data(self, key: str, fetch_func, *args, **kwargs):
        """Get data with caching to avoid frequent database queries"""
        now = time.time()
        if (key not in self.last_update or 
            now - self.last_update[key] > self.cache_duration):
            try:
                self.data_cache[key] = fetch_func(*args, **kwargs)
                self.last_update[key] = now
            except Exception as e:
                st.error(f"Error fetching {key}: {e}")
                return None
        return self.data_cache.get(key)
    
    def get_system_metrics(self) -> Dict[str, Any]:
        """Get current system metrics"""
        return {
            'cpu_percent': psutil.cpu_percent(interval=1),
            'memory_percent': psutil.virtual_memory().percent,
            'disk_percent': psutil.disk_usage('/').percent if os.name != 'nt' else psutil.disk_usage('C:').percent,
            'network_io': psutil.net_io_counters(),
            'timestamp': datetime.now()
        }
    
    def get_pipeline_status(self) -> Dict[str, Any]:
        """Get pipeline component status"""
        try:
            if not self.pipeline_orchestrator:
                return {'status': 'Not Running', 'components': {}}
            
            status = self.pipeline_orchestrator.get_status()
            return status
        except Exception as e:
            return {'status': 'Error', 'error': str(e), 'components': {}}
    
    def get_ml_metrics(self) -> Dict[str, Any]:
        """Get ML inference metrics from database"""
        try:
            conn = sqlite3.connect('performance_metrics.db')
            query = """
            SELECT * FROM ml_metrics 
            ORDER BY timestamp DESC 
            LIMIT 100
            """
            df = pd.read_sql_query(query, conn)
            conn.close()
            return df.to_dict('records') if not df.empty else []
        except Exception as e:
            return []
    
    def get_alerts_data(self) -> List[Dict[str, Any]]:
        """Get recent security alerts"""
        try:
            conn = sqlite3.connect('alerts.db')
            query = """
            SELECT * FROM alerts 
            ORDER BY timestamp DESC 
            LIMIT 50
            """
            df = pd.read_sql_query(query, conn)
            conn.close()
            return df.to_dict('records') if not df.empty else []
        except Exception as e:
            return []
    
    def get_performance_data(self) -> List[Dict[str, Any]]:
        """Get performance metrics from database"""
        try:
            conn = sqlite3.connect('performance_metrics.db')
            query = """
            SELECT * FROM system_metrics 
            ORDER BY timestamp DESC 
            LIMIT 100
            """
            df = pd.read_sql_query(query, conn)
            conn.close()
            return df.to_dict('records') if not df.empty else []
        except Exception as e:
            return []

def create_status_card(title: str, value: str, color: str = "blue"):
    """Create a status card widget"""
    st.markdown(f"""
    <div style="
        background-color: {color};
        padding: 1rem;
        border-radius: 0.5rem;
        margin: 0.5rem 0;
        color: white;
        text-align: center;
    ">
        <h3 style="margin: 0; color: white;">{title}</h3>
        <p style="margin: 0; font-size: 1.5rem; font-weight: bold;">{value}</p>
    </div>
    """, unsafe_allow_html=True)

def create_metric_chart(data: List[Dict], x_col: str, y_col: str, title: str):
    """Create a time series chart for metrics"""
    if not data:
        st.warning(f"No data available for {title}")
        return
    
    df = pd.DataFrame(data)
    if x_col not in df.columns or y_col not in df.columns:
        st.warning(f"Missing columns for {title}")
        return
    
    fig = px.line(df, x=x_col, y=y_col, title=title)
    fig.update_layout(height=400)
    st.plotly_chart(fig, use_container_width=True)

def main():
    """Main dashboard application"""
    st.set_page_config(
        page_title="ML-IDS Dashboard",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded"
    )
    
    # Initialize data manager
    if 'data_manager' not in st.session_state:
        st.session_state.data_manager = DashboardData()
    
    data_manager = st.session_state.data_manager
    
    # Sidebar
    st.sidebar.title("🛡️ ML-IDS Dashboard")
    st.sidebar.markdown("---")
    
    # Navigation
    page = st.sidebar.selectbox(
        "Select Page",
        ["Overview", "Deployment Status", "ML Inference", "Security Alerts", "Performance", "Configuration"]
    )
    
    # Auto-refresh toggle
    auto_refresh = st.sidebar.checkbox("Auto Refresh (30s)", value=True)
    
    if auto_refresh:
        time.sleep(30)
        st.rerun()
    
    # Manual refresh button
    if st.sidebar.button("🔄 Refresh Now"):
        st.rerun()
    
    # Main content
    if page == "Overview":
        show_overview_page(data_manager)
    elif page == "Deployment Status":
        show_deployment_page(data_manager)
    elif page == "ML Inference":
        show_ml_inference_page(data_manager)
    elif page == "Security Alerts":
        show_alerts_page(data_manager)
    elif page == "Performance":
        show_performance_page(data_manager)
    elif page == "Configuration":
        show_configuration_page(data_manager)

def show_overview_page(data_manager: DashboardData):
    """Show overview dashboard page"""
    st.title("🛡️ ML-IDS Pipeline Overview")
    
    # System status cards
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        system_metrics = data_manager.get_cached_data(
            'system_metrics', data_manager.get_system_metrics
        )
        if system_metrics:
            cpu_color = "green" if system_metrics['cpu_percent'] < 70 else "orange" if system_metrics['cpu_percent'] < 90 else "red"
            create_status_card("CPU Usage", f"{system_metrics['cpu_percent']:.1f}%", cpu_color)
    
    with col2:
        if system_metrics:
            mem_color = "green" if system_metrics['memory_percent'] < 70 else "orange" if system_metrics['memory_percent'] < 90 else "red"
            create_status_card("Memory Usage", f"{system_metrics['memory_percent']:.1f}%", mem_color)
    
    with col3:
        pipeline_status = data_manager.get_cached_data(
            'pipeline_status', data_manager.get_pipeline_status
        )
        if pipeline_status:
            status_color = "green" if pipeline_status['status'] == 'Running' else "red"
            create_status_card("Pipeline Status", pipeline_status['status'], status_color)
    
    with col4:
        alerts_data = data_manager.get_cached_data(
            'alerts_data', data_manager.get_alerts_data
        )
        if alerts_data:
            recent_alerts = len([a for a in alerts_data if 
                               datetime.fromisoformat(a.get('timestamp', '1970-01-01')) > 
                               datetime.now() - timedelta(hours=1)])
            alert_color = "green" if recent_alerts == 0 else "orange" if recent_alerts < 5 else "red"
            create_status_card("Alerts (1h)", str(recent_alerts), alert_color)
    
    st.markdown("---")
    
    # Recent activity
    col1, col2 = st.columns(2)
    
    with col1:
        st.subheader("📊 Recent ML Predictions")
        ml_metrics = data_manager.get_cached_data(
            'ml_metrics', data_manager.get_ml_metrics
        )
        if ml_metrics:
            df = pd.DataFrame(ml_metrics[-10:])  # Last 10 predictions
            if not df.empty:
                st.dataframe(df[['timestamp', 'prediction', 'confidence', 'risk_score']], use_container_width=True)
            else:
                st.info("No recent ML predictions available")
        else:
            st.info("No ML metrics data available")
    
    with col2:
        st.subheader("🚨 Recent Security Alerts")
        if alerts_data:
            recent_alerts = alerts_data[:5]  # Last 5 alerts
            for alert in recent_alerts:
                severity_color = {
                    'LOW': 'green',
                    'MEDIUM': 'orange', 
                    'HIGH': 'red',
                    'CRITICAL': 'darkred'
                }.get(alert.get('severity', 'LOW'), 'blue')
                
                st.markdown(f"""
                <div style="border-left: 4px solid {severity_color}; padding: 0.5rem; margin: 0.5rem 0; background-color: #f0f0f0;">
                    <strong>{alert.get('alert_type', 'Unknown')}</strong> - {alert.get('severity', 'LOW')}<br>
                    <small>{alert.get('timestamp', 'Unknown time')}</small><br>
                    {alert.get('description', 'No description')}
                </div>
                """, unsafe_allow_html=True)
        else:
            st.info("No recent alerts")

def show_deployment_page(data_manager: DashboardData):
    """Show deployment status page"""
    st.title("🚀 Deployment Status")
    
    # Pipeline status
    pipeline_status = data_manager.get_cached_data(
        'pipeline_status', data_manager.get_pipeline_status
    )
    
    if pipeline_status:
        st.subheader("Pipeline Components Status")
        
        components = pipeline_status.get('components', {})
        
        for component, status in components.items():
            col1, col2, col3 = st.columns([2, 1, 1])
            
            with col1:
                st.write(f"**{component.replace('_', ' ').title()}**")
            
            with col2:
                status_color = "🟢" if status.get('running', False) else "🔴"
                st.write(f"{status_color} {'Running' if status.get('running', False) else 'Stopped'}")
            
            with col3:
                if 'last_activity' in status:
                    st.write(f"Last: {status['last_activity']}")
    
    st.markdown("---")
    
    # System information
    st.subheader("System Information")
    
    system_info = {
        "Python Version": sys.version,
        "Platform": os.name,
        "Working Directory": os.getcwd(),
        "Process ID": os.getpid()
    }
    
    for key, value in system_info.items():
        st.write(f"**{key}:** {value}")
    
    # Configuration status
    st.subheader("Configuration Status")
    
    try:
        config = data_manager.config_manager.load_config()
        st.success("✅ Configuration loaded successfully")
        
        with st.expander("View Configuration"):
            st.json(config)
    except Exception as e:
        st.error(f"❌ Configuration error: {e}")

def show_ml_inference_page(data_manager: DashboardData):
    """Show ML inference details page"""
    st.title("🤖 ML Inference Details")
    
    # ML metrics
    ml_metrics = data_manager.get_cached_data(
        'ml_metrics', data_manager.get_ml_metrics
    )
    
    if ml_metrics:
        df = pd.DataFrame(ml_metrics)
        
        # Summary statistics
        col1, col2, col3, col4 = st.columns(4)
        
        with col1:
            avg_confidence = df['confidence'].mean() if 'confidence' in df.columns else 0
            create_status_card("Avg Confidence", f"{avg_confidence:.2f}", "blue")
        
        with col2:
            total_predictions = len(df)
            create_status_card("Total Predictions", str(total_predictions), "green")
        
        with col3:
            if 'prediction' in df.columns:
                malicious_count = len(df[df['prediction'] == 1])
                create_status_card("Malicious Detected", str(malicious_count), "red")
        
        with col4:
            if 'risk_score' in df.columns:
                avg_risk = df['risk_score'].mean()
                risk_color = "green" if avg_risk < 0.3 else "orange" if avg_risk < 0.7 else "red"
                create_status_card("Avg Risk Score", f"{avg_risk:.2f}", risk_color)
        
        st.markdown("---")
        
        # Charts
        col1, col2 = st.columns(2)
        
        with col1:
            if 'timestamp' in df.columns and 'confidence' in df.columns:
                create_metric_chart(ml_metrics, 'timestamp', 'confidence', 'Confidence Over Time')
        
        with col2:
            if 'timestamp' in df.columns and 'risk_score' in df.columns:
                create_metric_chart(ml_metrics, 'timestamp', 'risk_score', 'Risk Score Over Time')
        
        # Prediction distribution
        if 'prediction' in df.columns:
            st.subheader("Prediction Distribution")
            prediction_counts = df['prediction'].value_counts()
            fig = px.pie(values=prediction_counts.values, 
                        names=['Benign', 'Malicious'], 
                        title="Prediction Distribution")
            st.plotly_chart(fig, use_container_width=True)
        
        # Recent predictions table
        st.subheader("Recent Predictions")
        st.dataframe(df.head(20), use_container_width=True)
    
    else:
        st.info("No ML inference data available")

def show_alerts_page(data_manager: DashboardData):
    """Show security alerts page"""
    st.title("🚨 Security Alerts")
    
    alerts_data = data_manager.get_cached_data(
        'alerts_data', data_manager.get_alerts_data
    )
    
    if alerts_data:
        df = pd.DataFrame(alerts_data)
        
        # Alert summary
        col1, col2, col3, col4 = st.columns(4)
        
        with col1:
            total_alerts = len(df)
            create_status_card("Total Alerts", str(total_alerts), "blue")
        
        with col2:
            if 'severity' in df.columns:
                critical_alerts = len(df[df['severity'] == 'CRITICAL'])
                create_status_card("Critical Alerts", str(critical_alerts), "red")
        
        with col3:
            if 'timestamp' in df.columns:
                recent_alerts = len(df[pd.to_datetime(df['timestamp']) > 
                                   datetime.now() - timedelta(hours=24)])
                create_status_card("Last 24h", str(recent_alerts), "orange")
        
        with col4:
            if 'alert_type' in df.columns:
                unique_types = df['alert_type'].nunique()
                create_status_card("Alert Types", str(unique_types), "green")
        
        st.markdown("---")
        
        # Alert severity distribution
        if 'severity' in df.columns:
            st.subheader("Alert Severity Distribution")
            severity_counts = df['severity'].value_counts()
            fig = px.bar(x=severity_counts.index, y=severity_counts.values, 
                        title="Alerts by Severity")
            st.plotly_chart(fig, use_container_width=True)
        
        # Alert timeline
        if 'timestamp' in df.columns:
            st.subheader("Alert Timeline")
            df['timestamp'] = pd.to_datetime(df['timestamp'])
            df_timeline = df.groupby(df['timestamp'].dt.date).size().reset_index()
            df_timeline.columns = ['date', 'count']
            
            fig = px.line(df_timeline, x='date', y='count', title='Alerts Over Time')
            st.plotly_chart(fig, use_container_width=True)
        
        # Alerts table with filtering
        st.subheader("Alert Details")
        
        # Filters
        col1, col2 = st.columns(2)
        
        with col1:
            if 'severity' in df.columns:
                severity_filter = st.multiselect(
                    "Filter by Severity",
                    options=df['severity'].unique(),
                    default=df['severity'].unique()
                )
                df = df[df['severity'].isin(severity_filter)]
        
        with col2:
            if 'alert_type' in df.columns:
                type_filter = st.multiselect(
                    "Filter by Type",
                    options=df['alert_type'].unique(),
                    default=df['alert_type'].unique()
                )
                df = df[df['alert_type'].isin(type_filter)]
        
        # Display filtered alerts
        st.dataframe(df, use_container_width=True)
    
    else:
        st.info("No security alerts available")

def show_performance_page(data_manager: DashboardData):
    """Show performance monitoring page"""
    st.title("📈 Performance Monitoring")
    
    # Real-time system metrics
    system_metrics = data_manager.get_cached_data(
        'system_metrics', data_manager.get_system_metrics
    )
    
    if system_metrics:
        col1, col2, col3 = st.columns(3)
        
        with col1:
            create_status_card("CPU Usage", f"{system_metrics['cpu_percent']:.1f}%", "blue")
        
        with col2:
            create_status_card("Memory Usage", f"{system_metrics['memory_percent']:.1f}%", "green")
        
        with col3:
            create_status_card("Disk Usage", f"{system_metrics['disk_percent']:.1f}%", "orange")
    
    # Historical performance data
    performance_data = data_manager.get_cached_data(
        'performance_data', data_manager.get_performance_data
    )
    
    if performance_data:
        df = pd.DataFrame(performance_data)
        
        # Performance charts
        col1, col2 = st.columns(2)
        
        with col1:
            if 'timestamp' in df.columns and 'cpu_percent' in df.columns:
                create_metric_chart(performance_data, 'timestamp', 'cpu_percent', 'CPU Usage Over Time')
        
        with col2:
            if 'timestamp' in df.columns and 'memory_percent' in df.columns:
                create_metric_chart(performance_data, 'timestamp', 'memory_percent', 'Memory Usage Over Time')
        
        # Network I/O if available
        if system_metrics and 'network_io' in system_metrics:
            st.subheader("Network I/O")
            net_io = system_metrics['network_io']
            
            col1, col2 = st.columns(2)
            with col1:
                create_status_card("Bytes Sent", f"{net_io.bytes_sent / 1024 / 1024:.2f} MB", "blue")
            with col2:
                create_status_card("Bytes Received", f"{net_io.bytes_recv / 1024 / 1024:.2f} MB", "green")
    
    else:
        st.info("No performance data available")

def show_configuration_page(data_manager: DashboardData):
    """Show configuration management page"""
    st.title("⚙️ Configuration Management")
    
    try:
        config = data_manager.config_manager.load_config()
        
        st.subheader("Current Configuration")
        
        # Configuration editor
        config_json = st.text_area(
            "Edit Configuration (JSON)",
            value=json.dumps(config, indent=2),
            height=400
        )
        
        col1, col2 = st.columns(2)
        
        with col1:
            if st.button("💾 Save Configuration"):
                try:
                    new_config = json.loads(config_json)
                    data_manager.config_manager.save_config(new_config)
                    st.success("Configuration saved successfully!")
                except json.JSONDecodeError as e:
                    st.error(f"Invalid JSON: {e}")
                except Exception as e:
                    st.error(f"Error saving configuration: {e}")
        
        with col2:
            if st.button("🔄 Reset to Default"):
                try:
                    default_config = data_manager.config_manager.create_default_config()
                    data_manager.config_manager.save_config(default_config)
                    st.success("Configuration reset to default!")
                    st.rerun()
                except Exception as e:
                    st.error(f"Error resetting configuration: {e}")
        
        # Configuration validation
        st.subheader("Configuration Validation")
        
        try:
            parsed_config = json.loads(config_json)
            validator = data_manager.config_manager.validator
            
            if validator.validate_config(parsed_config):
                st.success("✅ Configuration is valid")
            else:
                st.error("❌ Configuration validation failed")
                
        except json.JSONDecodeError:
            st.error("❌ Invalid JSON format")
        except Exception as e:
            st.error(f"❌ Validation error: {e}")
    
    except Exception as e:
        st.error(f"Error loading configuration: {e}")
        
        if st.button("Create Default Configuration"):
            try:
                default_config = data_manager.config_manager.create_default_config()
                data_manager.config_manager.save_config(default_config)
                st.success("Default configuration created!")
                st.rerun()
            except Exception as e:
                st.error(f"Error creating default configuration: {e}")

if __name__ == "__main__":
    main()