"""
Enhanced Metrics Display Module
Shows KPIs with improved styling and information
"""
import streamlit as st


def display_kpi(total, threats, top_attack, latest_ip):
    """
    Display 5 column KPI metrics with enhanced styling
    
    Args:
        total: Total number of alerts
        threats: Number of threat alerts
        top_attack: Most common attack type
        latest_ip: Latest source IP
    """
    col1, col2, col3, col4, col5 = st.columns(5)
    
    # Total Alerts
    with col1:
        st.metric(
            label="Total Alerts",
            value=f"{total:,}",
            delta="New",
            delta_color="off"
        )
    
    # Threats Detected
    with col2:
        threat_pct = (threats / total * 100) if total > 0 else 0
        delta_text = f"{threats:,} ({threat_pct:.1f}%)"
        st.metric(
            label="Threats",
            value=f"{threats:,}",
            delta=delta_text,
            delta_color="inverse" if threats > 0 else "off"
        )
    
    # Top Attack Type
    with col3:
        st.metric(
            label="Top Threat",
            value=f"{top_attack}",
            delta="Most active"
        )
    
    # Latest Source IP
    with col4:
        st.metric(
            label="Latest IP",
            value=latest_ip[:20] if len(str(latest_ip)) > 20 else latest_ip,
            delta="Last alert"
        )
    
    # Threat Rate
    with col5:
        threat_rate = (threats / total * 100) if total > 0 else 0
        
        if threat_rate > 50:
            rate_status = "Critical"
            rate_color = "inverse"
        elif threat_rate > 20:
            rate_status = "High"
            rate_color = "inverse"
        elif threat_rate > 5:
            rate_status = "Medium"
            rate_color = "off"
        else:
            rate_status = "Low"
            rate_color = "off"
        
        st.metric(
            label="Threat Rate",
            value=f"{threat_rate:.1f}%",
            delta=rate_status,
            delta_color=rate_color
        )
    
    st.divider()
