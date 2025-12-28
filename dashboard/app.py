"""
Snort AI Dashboard - Real-time Threat Monitoring & Analysis
Enhanced with improved UI, filtering, and advanced features
"""
import streamlit as st
import pandas as pd
import time
import logging
import os
from pathlib import Path
from datetime import datetime, timedelta

from backend.data_manager import (
    load_data,
    get_metrics,
    get_attack_stats,
    DB_PATH,
    DATA_SOURCE_MODE,
    DATA_SOURCE_LABEL,
)
from frontend.metrics import display_kpi
from frontend.charts import render_charts

# Setup logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# Page configuration with optimized layout
st.set_page_config(
    page_title="Snort AI - Realtime Threat Monitor",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
    menu_items={"About": "Snort AI IDS Dashboard - Real-time Network Threat Detection"}
)

# Load CSS
try:
    with open("frontend/styles.css") as f:
        st.markdown(f"<style>{f.read()}</style>", unsafe_allow_html=True)
except FileNotFoundError:
    logger.warning("CSS file not found")

# Initialize session state for better state management
if 'last_refresh' not in st.session_state:
    st.session_state.last_refresh = datetime.now()
if 'data_cache' not in st.session_state:
    st.session_state.data_cache = None

# Sidebar configuration
with st.sidebar:
    st.header("Dashboard Settings")
    
    # Auto-refresh controls
    st.subheader("Refresh Settings")
    col1, col2 = st.columns(2)
    with col1:
        refresh_interval = st.slider(
            "Interval (sec)",
            min_value=1,
            max_value=30,
            value=3,
            help="Refresh rate in seconds"
        )
    with col2:
        auto_refresh = st.checkbox("Auto Refresh", value=True)
    
    st.divider()
    
    # Data filtering
    st.subheader("Data Filters")
    
    max_records = st.slider(
        "Max Records",
        min_value=50,
        max_value=5000,
        value=500,
        step=50,
        help="Number of recent alerts to load"
    )
    
    # Time range filter
    time_range = st.selectbox(
        "Time Range",
        ["Last Hour", "Last 6 Hours", "Last 24 Hours", "All Time"],
        help="Filter alerts by time period"
    )
    
    st.divider()
    
    # Threat type filter
    st.subheader("Threat Filters")
    threat_filter = st.multiselect(
        "Show Threat Types",
        options=["Benign", "WebAttack", "Bruteforce", "DDoS", "DoS", 
                "Infiltration", "Botnet", "PortScan"],
        default=["WebAttack", "Bruteforce", "DDoS", "DoS", "Infiltration", "Botnet", "PortScan"],
        help="Select threat types to display"
    )
    
    show_benign = st.checkbox("Include Benign Traffic", value=False)
    if show_benign:
        threat_filter = threat_filter + ["Benign"]
    
    st.divider()
    
    # System status
    st.subheader("📡 System Status")
    status_col1, status_col2 = st.columns(2)
    with status_col1:
        st.metric("Current Time", datetime.now().strftime("%H:%M:%S"))
    with status_col2:
        st.metric("Refresh", f"{refresh_interval}s")
    
    last_update_text = st.empty()
    
    # Manual refresh button
    st.divider()
    if st.button("🔄 Refresh Now", use_container_width=True):
        st.session_state.data_cache = None
        st.rerun()

st.session_state.refresh_interval_value = refresh_interval

db_path = os.getenv("DB_PATH", DB_PATH)
db_filename = Path(db_path).name
data_source_mode = "Demo Dataset" if DATA_SOURCE_MODE == "demo" else "Live Stream"
dataset_label = os.getenv("DASHBOARD_DATASET_LABEL", DATA_SOURCE_LABEL)
hero_refresh = st.session_state.get("refresh_interval_value", refresh_interval)

hero_html = f"""
<div class="cyber-hero">
    <div class="hero-copy">
        <p class="eyebrow">Network Defense Console</p>
        <h1>Snort AI Command Center</h1>
        <p>Realtime fusion of Snort detections with AI telemetry for deep visibility across every segment.</p>
        <span class="hero-chip">Mode · {data_source_mode}</span>
    </div>
    <div class="hero-side">
        <div class="hero-stat">
            <span class="label">Dataset</span>
            <span class="value">{dataset_label}</span>
        </div>
        <div class="hero-stat">
            <span class="label">Database</span>
            <span class="value">{db_filename}</span>
        </div>
        <div class="hero-stat">
            <span class="label">Auto Refresh</span>
            <span class="value">{hero_refresh}s</span>
        </div>
    </div>
</div>
"""

st.markdown(hero_html, unsafe_allow_html=True)


def apply_filters(df, threat_filter, time_range):
    """Apply time and threat filters to dataframe"""
    if df.empty:
        return df
    
    try:
        # Apply threat filter
        if threat_filter:
            df = df[df['prediction'].isin(threat_filter)]
        
        # Apply time filter
        if 'timestamp' in df.columns:
            df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
            now = datetime.now()
            
            if time_range == "Last Hour":
                cutoff = now - timedelta(hours=1)
            elif time_range == "Last 6 Hours":
                cutoff = now - timedelta(hours=6)
            elif time_range == "Last 24 Hours":
                cutoff = now - timedelta(hours=24)
            else:  # All Time
                cutoff = now - timedelta(days=365*10)
            
            df = df[df['timestamp'] >= cutoff]
        
        return df
    except Exception as e:
        logger.error(f"Filter error: {e}")
        return df


# Main content area
placeholder_status = st.empty()
placeholder_kpis = st.empty()
placeholder_charts = st.empty()
placeholder_tabs = st.empty()
last_update_text = st.empty()

# Load data with auto-refresh logic
if 'last_update_time' not in st.session_state:
    st.session_state.last_update_time = 0

current_time = time.time()

# Load data with caching
if (current_time - st.session_state.last_update_time) >= refresh_interval or st.session_state.data_cache is None:
    with st.spinner("⏳ Loading data..."):
        df = load_data(limit=max_records)
        st.session_state.data_cache = df
        st.session_state.last_refresh = datetime.now()
        st.session_state.last_update_time = current_time
else:
    df = st.session_state.data_cache if st.session_state.data_cache is not None else load_data(limit=max_records)

# Apply filters
df_filtered = apply_filters(df, threat_filter, time_range)

status_class = "online" if not df.empty else "offline"
status_text = "Sensors Online" if not df.empty else "Awaiting Traffic"
alert_summary = f"{len(df_filtered)} displayed · {len(df)} total"
status_html = f"""
<div class="status-banner">
  <span class="status-pill {status_class}">{status_text}</span>
  <span class="status-label">Last sync {st.session_state.last_refresh.strftime('%H:%M:%S')}</span>
  <span class="status-label">{alert_summary}</span>
  <span class="status-label">Source · {data_source_mode}</span>
</div>
"""
placeholder_status.markdown(status_html, unsafe_allow_html=True)

# Display KPIs
if not df.empty:
    total_alerts, threat_count, top_threat, latest_ip = get_metrics(df)
    attack_stats = get_attack_stats(df_filtered)
    
    with placeholder_kpis.container():
        st.subheader("📊 Key Performance Indicators")
        
        kpi_cols = st.columns(5)
        with kpi_cols[0]:
            st.metric("Total Alerts", f"{total_alerts:,}", delta="+1")
        with kpi_cols[1]:
            st.metric("Threats", f"{threat_count:,}", delta_color="inverse")
        with kpi_cols[2]:
            threat_pct = (threat_count / total_alerts * 100) if total_alerts > 0 else 0
            st.metric("Threat %", f"{threat_pct:.1f}%", delta=None)
        with kpi_cols[3]:
            st.metric("Top Threat", top_threat)
        with kpi_cols[4]:
            st.metric("Latest IP", latest_ip)

# Charts and visualization
if not df.empty:
    with placeholder_charts.container():
        st.divider()
        render_charts(df_filtered, df)

# Tabs for detailed views
with placeholder_tabs.container():
    st.divider()
    tab1, tab2, tab3, tab4 = st.tabs(
        ["📝 Live Logs", "📈 Statistics", "🎯 Threat Analysis", "⚙️ Details"]
    )
    
    # Tab 1: Live Logs
    with tab1:
        st.subheader("Live Traffic Logs")
        
        if not df_filtered.empty:
            # Column selector
            col_select = st.multiselect(
                "Select Columns",
                options=df_filtered.columns.tolist(),
                default=["timestamp", "src_ip", "dst_ip", "proto", "prediction", "confidence"],
                key="tab1_col_select"
            )
            
            # Display data
            df_display = df_filtered[col_select].copy()
            
            # Format confidence
            if 'confidence' in df_display.columns:
                df_display['confidence'] = df_display['confidence'].apply(
                    lambda x: f"{float(x):.1%}" if isinstance(x, (int, float)) else str(x)
                )
            
            # Sort by timestamp (descending)
            if 'timestamp' in df_display.columns:
                df_display = df_display.sort_values('timestamp', ascending=False)
            
            # Color code rows
            def highlight_prediction(row):
                if 'prediction' in row.index:
                    if row['prediction'] == 'Benign':
                        return ['background-color: rgba(76, 175, 80, 0.1)'] * len(row)
                    else:
                        return ['background-color: rgba(244, 67, 54, 0.15)'] * len(row)
                return [''] * len(row)
            
            styled_df = df_display.style.apply(highlight_prediction, axis=1)
            st.dataframe(styled_df, use_container_width=True, height=500)
            
            # Download option
            csv = df_display.to_csv(index=False)
            st.download_button(
                label="📥 Download as CSV",
                data=csv,
                file_name=f"alerts_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv",
                key="download_csv_tab1"
            )
        else:
            st.info("No alerts match the selected filters")
    
    # Tab 2: Statistics
    with tab2:
        st.subheader("Threat Statistics")
        
        if not df_filtered.empty and 'prediction' in df_filtered.columns:
            stats = df_filtered['prediction'].value_counts()
            
            col_stats1, col_stats2 = st.columns(2)
            
            with col_stats1:
                st.write("**Threat Count**")
                st.bar_chart(stats)
            
            with col_stats2:
                st.write("**Threat Distribution**")
                st.write(stats.to_frame("Count"))
        else:
            st.info("No data available for statistics")
    
    # Tab 3: Threat Analysis
    with tab3:
        st.subheader("Threat Analysis")
        
        if not df_filtered.empty:
            # Source IP analysis
            st.write("**Top Source IPs**")
            if 'src_ip' in df_filtered.columns:
                top_ips = df_filtered['src_ip'].value_counts().head(10)
                st.bar_chart(top_ips)
            
            # Protocol analysis
            if 'proto' in df_filtered.columns:
                st.write("**Protocol Distribution**")
                proto_dist = df_filtered['proto'].value_counts()
                st.bar_chart(proto_dist)
        else:
            st.info("No data available for analysis")
    
    # Tab 4: Detailed View
    with tab4:
        st.subheader("Alert Details")
        
        if not df_filtered.empty:
            # Select an alert to view
            alert_idx = st.selectbox(
                "Select Alert #",
                range(len(df_filtered)),
                format_func=lambda x: f"Alert {x + 1}",
                key="alert_selector_tab4"
            )
            
            alert = df_filtered.iloc[alert_idx]
            
            col_d1, col_d2 = st.columns(2)
            
            with col_d1:
                st.write("**Basic Info**")
                for key in ['timestamp', 'src_ip', 'dst_ip', 'proto']:
                    if key in alert.index:
                        st.write(f"- **{key}**: {alert[key]}")
            
            with col_d2:
                st.write("**Prediction**")
                for key in ['prediction', 'confidence', 'msg']:
                    if key in alert.index:
                        st.write(f"- **{key}**: {alert[key]}")
        else:
            st.info("No alerts to display")

# Update last refresh time display
with last_update_text:
    st.caption(f"⏰ Last updated: {st.session_state.last_refresh.strftime('%H:%M:%S')}")

# Auto-refresh mechanism
# Non-blocking periodic refresh using query params to throttle rerun
if auto_refresh:
    try:
        params = st.experimental_get_query_params()
        last = float(params.get("last", [0])[0])
    except Exception:
        last = 0.0

    now = time.time()
    if 'last_auto_rerun' not in st.session_state:
        st.session_state.last_auto_rerun = 0.0

    if now - last >= refresh_interval:
        st.experimental_set_query_params(last=str(now))
        st.experimental_rerun()