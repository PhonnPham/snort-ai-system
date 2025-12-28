#!/usr/bin/env python3
"""
Snort Alert Parser - Parse Snort fast alerts and forward to database
Handles WebAttack detection from Snort DPI rules
"""
import sys
import re
import sqlite3
import time
import logging
from pathlib import Path
from datetime import datetime
from contextlib import contextmanager
from threading import Lock

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

# Config
ALERT_FILE = "/var/log/snort/alert_fast.txt"
DB_PATH = "/data/db/alerts.db"
CHECK_INTERVAL = 1  # Check for new alerts every 1 second

db_lock = Lock()

@contextmanager
def get_db_connection():
    """Thread-safe database connection"""
    with db_lock:
        conn = sqlite3.connect(DB_PATH, timeout=10)
        conn.execute("PRAGMA journal_mode=WAL;")
        try:
            yield conn
            conn.commit()
        except:
            conn.rollback()
            raise
        finally:
            conn.close()

def init_database():
    """Initialize alerts database"""
    try:
        Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
        with get_db_connection() as conn:
            conn.execute('''CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                proto TEXT,
                msg TEXT,
                prediction TEXT,
                confidence REAL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )''')
            conn.execute('CREATE INDEX IF NOT EXISTS idx_timestamp ON alerts(timestamp DESC)')
        logger.info("✅ Database initialized")
    except Exception as e:
        logger.error(f"❌ Database init failed: {e}")

def parse_snort_alert(line):
    """
    Parse Snort fast alert format:
    12/21-02:30:45.123456 [**] [1:1001001:2] [WebAttack] SQLi - UNION SELECT [**] [Priority: 0] {TCP} 192.168.88.1:54321 -> 192.168.88.69:80
    """
    try:
        # Regex pattern for Snort fast alert
        pattern = r'(\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)\s+\[\*\*\]\s+\[.*?\]\s+(.*?)\s+\[\*\*\].*?\{(\w+)\}\s+(\d+\.\d+\.\d+\.\d+):(\d+)\s+->\s+(\d+\.\d+\.\d+\.\d+):(\d+)'
        
        match = re.search(pattern, line)
        if not match:
            return None
        
        timestamp_str = match.group(1)
        msg = match.group(2).strip()
        proto = match.group(3)
        src_ip = match.group(4)
        src_port = match.group(5)
        dst_ip = match.group(6)
        dst_port = match.group(7)
        
        # Convert timestamp to ISO format
        current_year = datetime.now().year
        timestamp = datetime.strptime(f"{current_year}/{timestamp_str}", "%Y/%m/%d-%H:%M:%S.%f")
        
        # Determine prediction type from message
        prediction = "WebAttack"  # Default
        if "[WebAttack]" in msg:
            prediction = "WebAttack"
        
        return {
            'timestamp': timestamp.isoformat(),
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'proto': proto,
            'msg': msg,
            'prediction': prediction,
            'confidence': 0.95  # High confidence from signature-based detection
        }
    
    except Exception as e:
        logger.error(f"❌ Parse error: {e} | Line: {line[:100]}")
        return None

def store_alert(alert):
    """Store alert in database"""
    try:
        with get_db_connection() as conn:
            conn.execute('''
                INSERT INTO alerts (timestamp, src_ip, dst_ip, proto, msg, prediction, confidence)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            ''', (
                alert['timestamp'],
                alert['src_ip'],
                alert['dst_ip'],
                alert['proto'],
                alert['msg'],
                alert['prediction'],
                alert['confidence']
            ))
        logger.info(f"📥 Snort Alert: {alert['prediction']} | {alert['src_ip']} → {alert['dst_ip']} | {alert['msg'][:50]}")
    except Exception as e:
        logger.error(f"❌ Store alert failed: {e}")

def tail_file(filepath):
    """
    Tail a file and yield new lines
    Similar to 'tail -f' in Unix
    """
    filepath = Path(filepath)
    
    # Wait for file to exist
    while not filepath.exists():
        logger.warning(f"⏳ Waiting for {filepath} to exist...")
        time.sleep(5)
    
    logger.info(f"✅ Monitoring {filepath}")
    
    # Open file and seek to end
    with open(filepath, 'r') as f:
        # Seek to end of file
        f.seek(0, 2)  # 2 = end of file
        
        while True:
            line = f.readline()
            if line:
                yield line.strip()
            else:
                time.sleep(CHECK_INTERVAL)

def main():
    """Main loop - monitor Snort alerts and forward to database"""
    logger.info("🚀 Starting Snort Alert Parser")
    logger.info(f"📂 Alert file: {ALERT_FILE}")
    logger.info(f"💾 Database: {DB_PATH}")
    
    # Initialize database
    init_database()
    
    # Monitor alert file
    alert_count = 0
    for line in tail_file(ALERT_FILE):
        if not line or line.startswith('#'):
            continue
        
        alert = parse_snort_alert(line)
        if alert:
            store_alert(alert)
            alert_count += 1
            
            # Log stats every 100 alerts
            if alert_count % 100 == 0:
                logger.info(f"📊 Processed {alert_count} Snort alerts")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        logger.info("⏹️  Snort Alert Parser stopped")
        sys.exit(0)
    except Exception as e:
        logger.error(f"❌ Fatal error: {e}")
        sys.exit(1)
