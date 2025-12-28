"""
Database manager for dashboard
"""
import pandas as pd
import sqlite3
import os
import logging
from contextlib import contextmanager
from threading import Lock

logger = logging.getLogger(__name__)

# Database discovery logic (supports demo snapshots without touching live DB)
PRIMARY_DB_PATH = os.getenv("PRIMARY_DB_PATH", "/data/db/alerts.db")
DEMO_DB_PATH = os.getenv("DEMO_DB_PATH", "/data/db/demo_alerts.db")
EXPLICIT_DB_PATH = os.getenv("DB_PATH")
USE_DEMO_DATA = os.getenv("USE_DEMO_DATA", "0") == "1"

if EXPLICIT_DB_PATH:
    DB_PATH = EXPLICIT_DB_PATH
elif USE_DEMO_DATA:
    DB_PATH = DEMO_DB_PATH
elif os.path.exists(PRIMARY_DB_PATH):
    DB_PATH = PRIMARY_DB_PATH
elif os.path.exists(DEMO_DB_PATH):
    DB_PATH = DEMO_DB_PATH
else:
    # Fallback to primary path even if it does not exist yet
    DB_PATH = PRIMARY_DB_PATH

DATA_SOURCE_MODE = "demo" if DB_PATH == DEMO_DB_PATH or "demo" in os.path.basename(DB_PATH).lower() else "live"
DATA_SOURCE_LABEL = os.getenv(
    "DASHBOARD_DATASET_LABEL",
    "Demo Dataset" if DATA_SOURCE_MODE == "demo" else "Live Stream"
)
DB_LOCK = Lock()

# Default read timeout
DB_TIMEOUT = 30


@contextmanager
def get_db_connection(readonly=True):
    """Get thread-safe database connection"""
    conn = None
    error_occurred = False
    
    try:
        with DB_LOCK:
            # Note: Removed readonly URI mode due to permission issues
            # SQLite read-only mode doesn't work well with Docker volume mounts
            conn = sqlite3.connect(DB_PATH, timeout=DB_TIMEOUT, check_same_thread=False)
            conn.row_factory = sqlite3.Row
        
    except sqlite3.OperationalError as e:
        logger.warning(f"Database locked: {e}")
        error_occurred = True
    except Exception as e:
        logger.error(f"Database error: {e}")
        error_occurred = True
    
    try:
        if error_occurred or conn is None:
            yield None
        else:
            yield conn
            if not readonly:
                conn.commit()
    finally:
        if conn:
            try:
                conn.close()
            except:
                pass


def load_data(limit=1000):
    """
    Load recent alerts from database
    
    Args:
        limit: Max number of records to return
    
    Returns:
        pd.DataFrame with alerts
    """
    if not os.path.exists(DB_PATH):
        logger.warning(f"Database not found: {DB_PATH}")
        return pd.DataFrame()
    
    try:
        with get_db_connection(readonly=True) as conn:
            if conn is None:
                return pd.DataFrame()
            
            # Check if table exists
            query = "SELECT name FROM sqlite_master WHERE type='table' AND name='alerts'"
            result = pd.read_sql_query(query, conn)
            
            if result.empty:
                logger.debug("Alerts table doesn't exist yet")
                return pd.DataFrame()
            
            # Get recent alerts, ordered by id (newest first)
            query = f"""
                SELECT * FROM alerts 
                ORDER BY id DESC 
                LIMIT {limit}
            """
            df = pd.read_sql_query(query, conn)
            
            if df.empty:
                logger.debug("No alerts found")
                return df
            
            # Convert timestamp to datetime
            if 'timestamp' in df.columns:
                df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
            
            # Fill missing values
            df = df.fillna('')
            
            logger.debug(f"Loaded {len(df)} alerts")
            return df
            
    except sqlite3.OperationalError as e:
        logger.warning(f"Database locked, skipping read: {e}")
        return pd.DataFrame()
    except Exception as e:
        logger.error(f"Failed to load data: {e}", exc_info=True)
        return pd.DataFrame()


def get_metrics(df):
    """
    Calculate KPI metrics from alerts dataframe
    
    Returns:
        (total_packets, threat_count, top_attack, latest_ip)
    """
    if df.empty:
        return 0, 0, "None", "N/A"
    
    try:
        total_packets = len(df)
        
        # Count threats
        if 'prediction' in df.columns:
            threat_df = df[df['prediction'] != 'Benign']
            threat_count = len(threat_df)
            
            # Find top attack
            if not threat_df.empty and len(threat_df) > 0:
                top_attack = threat_df['prediction'].value_counts().index[0]
            else:
                top_attack = "None"
        else:
            threat_count = 0
            top_attack = "None"
        
        # Latest source IP
        latest_ip = df.iloc[0]['src_ip'] if 'src_ip' in df.columns else "N/A"
        
        return total_packets, threat_count, top_attack, latest_ip
        
    except Exception as e:
        logger.error(f"Failed to compute metrics: {e}")
        return 0, 0, "Error", "N/A"


def get_attack_stats(df):
    """Get attack type statistics"""
    if df.empty or 'prediction' not in df.columns:
        return {}
    
    try:
        stats = df['prediction'].value_counts().to_dict()
        return stats
    except Exception as e:
        logger.error(f"Failed to compute stats: {e}")
        return {}
