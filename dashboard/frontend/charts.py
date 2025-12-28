"""
Enhanced Charts Module for Snort AI Dashboard
Provides improved visualizations with better colors, interactivity, and formatting
"""
import plotly.graph_objects as go
import plotly.express as px
import pandas as pd
import streamlit as st
from datetime import datetime

# Color scheme for threat types - Modern palette
THREAT_COLORS = {
    'Benign': '#10b981',          # Emerald green
    'WebAttack': '#ef4444',       # Vibrant red
    'Bruteforce': '#f59e0b',      # Amber/Orange
    'DDoS': '#ec4899',            # Pink
    'DoS': '#f87171',             # Light red
    'Infiltration': '#a855f7',    # Purple
    'Botnet': '#3b82f6',          # Blue
    'PortScan': '#06b6d4'         # Cyan
}

# Modern Plotly template
PLOTLY_TEMPLATE = "plotly_dark"
LAYOUT_DEFAULTS = {
    "paper_bgcolor": "rgba(15, 21, 53, 0.8)",
    "plot_bgcolor": "rgba(21, 31, 63, 0.5)",
    "font": {"family": "Courier New, monospace", "color": "#e8eef7"},
    "hovermode": "x unified",
    "margin": {"l": 50, "r": 50, "t": 50, "b": 50}
}


def render_charts(df_filtered, df_all):
    """
    Render comprehensive chart dashboard with multiple visualizations
    
    Args:
        df_filtered: Filtered data for display
        df_all: All data for comparison
    """
    if df_filtered.empty and df_all.empty:
        st.info("📊 No data available for charts")
        return
    
    st.subheader("📊 Real-time Analytics Dashboard")
    
    # Row 1: Main threat distribution
    col1, col2 = st.columns([1.5, 1])
    
    # Threat Distribution Pie Chart
    with col1:
        st.write("**Threat Distribution** (Filtered)")
        if 'prediction' in df_filtered.columns and not df_filtered.empty:
            threat_counts = df_filtered['prediction'].value_counts().reset_index()
            threat_counts.columns = ['Threat Type', 'Count']
            
            # Sort by count descending
            threat_counts = threat_counts.sort_values('Count', ascending=False)
            
            colors = [THREAT_COLORS.get(threat, '#808080') for threat in threat_counts['Threat Type']]
            
            fig_pie = go.Figure(data=[go.Pie(
                labels=threat_counts['Threat Type'],
                values=threat_counts['Count'],
                marker=dict(colors=colors, line=dict(color='#0f1535', width=2)),
                hovertemplate='<b>%{label}</b><br>Count: %{value}<br>%{percent}<extra></extra>',
                hole=0.4
            )])
            
            fig_pie.update_layout(
                height=400,
                margin=dict(t=20, b=20, l=20, r=20),
                showlegend=True,
                font=dict(size=11, color="#e8eef7"),
                template=PLOTLY_TEMPLATE,
                paper_bgcolor=LAYOUT_DEFAULTS["paper_bgcolor"],
                plot_bgcolor=LAYOUT_DEFAULTS["plot_bgcolor"]
            )
            st.plotly_chart(fig_pie, use_container_width=True)
        else:
            st.warning("No threat data available")
    
    # Threat Over Time
    with col2:
        st.write("**Threat Count Summary**")
        if 'prediction' in df_all.columns:
            threat_summary = df_all['prediction'].value_counts().reset_index()
            threat_summary.columns = ['Threat Type', 'Total Count']
            threat_summary = threat_summary.sort_values('Total Count', ascending=True)
            
            colors_bar = [THREAT_COLORS.get(threat, '#808080') for threat in threat_summary['Threat Type']]
            
            fig_bar = go.Figure(data=[go.Bar(
                y=threat_summary['Threat Type'],
                x=threat_summary['Total Count'],
                orientation='h',
                marker=dict(color=colors_bar, line=dict(color='white', width=1)),
                hovertemplate='<b>%{y}</b><br>Total: %{x}<extra></extra>'
            )])
            
            fig_bar.update_layout(
                height=400,
                margin=dict(t=20, b=20, l=150, r=20),
                font=dict(size=10),
                xaxis=dict(title='Count')
            )
            st.plotly_chart(fig_bar, use_container_width=True)
    
    # Row 2: Source IP and Protocol analysis
    col3, col4 = st.columns(2)
    
    # Top Source IPs
    with col3:
        st.write("**Top 10 Source IPs (Filtered)**")
        if 'src_ip' in df_filtered.columns and not df_filtered.empty:
            top_ips = df_filtered['src_ip'].value_counts().head(10).reset_index()
            top_ips.columns = ['Source IP', 'Packets']
            top_ips = top_ips.sort_values('Packets', ascending=True)
            
            fig_ips = go.Figure(data=[go.Bar(
                y=top_ips['Source IP'],
                x=top_ips['Packets'],
                orientation='h',
                marker=dict(
                    color=top_ips['Packets'],
                    colorscale='Reds',
                    line=dict(color='darkred', width=1)
                ),
                hovertemplate='<b>%{y}</b><br>Packets: %{x}<extra></extra>'
            )])
            
            fig_ips.update_layout(
                height=400,
                margin=dict(t=20, b=20, l=150, r=20),
                font=dict(size=9),
                xaxis=dict(title='Packet Count'),
                showlegend=False
            )
            st.plotly_chart(fig_ips, use_container_width=True)
        else:
            st.info("No IP data available")
    
    # Protocol Distribution
    with col4:
        st.write("**Protocol Distribution (Filtered)**")
        if 'proto' in df_filtered.columns and not df_filtered.empty:
            proto_dist = df_filtered['proto'].value_counts().reset_index()
            proto_dist.columns = ['Protocol', 'Count']
            
            fig_proto = go.Figure(data=[go.Pie(
                labels=proto_dist['Protocol'],
                values=proto_dist['Count'],
                marker=dict(
                    colors=['#FF6B6B', '#4ECDC4', '#45B7D1', '#FFA07A', '#98D8C8'],
                    line=dict(color='white', width=2)
                ),
                hovertemplate='<b>%{label}</b><br>Count: %{value}<br>%{percent}<extra></extra>'
            )])
            
            fig_proto.update_layout(
                height=400,
                margin=dict(t=20, b=20, l=20, r=20),
                showlegend=True,
                font=dict(size=10)
            )
            st.plotly_chart(fig_proto, use_container_width=True)
        else:
            st.info("No protocol data available")
    
    # Row 3: Time-series trend (if timestamp available)
    if 'timestamp' in df_filtered.columns:
        st.write("**Alert Trends Over Time (Last 100 Filtered Alerts)**")
        try:
            df_timeline = df_filtered.copy()
            df_timeline['timestamp'] = pd.to_datetime(df_timeline['timestamp'], errors='coerce')
            df_timeline = df_timeline.dropna(subset=['timestamp']).sort_values('timestamp')
            
            if not df_timeline.empty:
                # Create timeline
                df_timeline['hour'] = df_timeline['timestamp'].dt.floor('H')
                hourly_counts = df_timeline.groupby(['hour', 'prediction']).size().reset_index(name='count')
                
                fig_timeline = px.line(
                    hourly_counts,
                    x='hour',
                    y='count',
                    color='prediction',
                    color_discrete_map=THREAT_COLORS,
                    title='Alert Timeline by Threat Type',
                    markers=True,
                    line_shape='linear'
                )
                
                fig_timeline.update_layout(
                    height=300,
                    margin=dict(t=40, b=20, l=60, r=20),
                    hovermode='x unified',
                    font=dict(size=10),
                    xaxis=dict(title='Time'),
                    yaxis=dict(title='Alert Count')
                )
                
                st.plotly_chart(fig_timeline, use_container_width=True)
        except Exception as e:
            st.warning(f"Could not generate timeline: {e}")


def render_simple_charts(df):
    """Fallback simple chart rendering"""
    if df.empty:
        return
    
    col1, col2 = st.columns(2)
    
    with col1:
        if 'prediction' in df.columns:
            st.write("**Threat Distribution**")
            st.bar_chart(df['prediction'].value_counts())
    
    with col2:
        if 'src_ip' in df.columns:
            st.write("**Top Source IPs**")
            st.bar_chart(df['src_ip'].value_counts().head(10))
