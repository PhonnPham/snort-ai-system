"""
Utility functions for FastAPI app
Note: Most functionality moved to preprocessing.py
"""
import json
import logging

logger = logging.getLogger(__name__)


def validate_json(data: str) -> dict:
    """Safely parse JSON string"""
    try:
        return json.loads(data)
    except json.JSONDecodeError as e:
        logger.error(f"Invalid JSON: {e}")
        return {}


def format_log_message(src_ip, dst_ip, proto, msg):
    """Format a log message"""
    return f"{src_ip}:{proto}>{dst_ip} | {msg}"
