#!/usr/bin/env python3
"""
Real feature extractor using actual packet capture data
Replaces fake feature extraction from Snort logs
"""

import os
import glob
import pandas as pd
import numpy as np
from pathlib import Path
import logging
import subprocess
import sys

logger = logging.getLogger(__name__)

class RealFeatureExtractor:
    """Extract real 78 CIC-IDS2018 features from pcap files"""
    
    def __init__(self, pcap_dir="/data/pcaps", flow_analyzer_path="/app/flow_analyzer.py"):
        self.pcap_dir = pcap_dir
        self.flow_analyzer_path = flow_analyzer_path
        os.makedirs(pcap_dir, exist_ok=True)
    
    def extract_from_pcap(self, pcap_file):
        """
        Extract 78 real features from a pcap file
        Returns: DataFrame with 78 columns (matching model training features)
        """
        
        if not os.path.exists(pcap_file):
            logger.error(f"❌ PCAP file not found: {pcap_file}")
            return None
        
        logger.info(f"📖 Extracting features from: {pcap_file}")
        
        try:
            # Call flow analyzer
            result = subprocess.run(
                [sys.executable, self.flow_analyzer_path, pcap_file],
                capture_output=True,
                text=True,
                timeout=60
            )
            
            if result.returncode != 0:
                logger.error(f"❌ Flow analyzer failed: {result.stderr}")
                return None
            
            # Read output CSV
            output_csv = pcap_file.replace('.pcap', '_flows.csv')
            if not os.path.exists(output_csv):
                logger.error(f"❌ Output CSV not created: {output_csv}")
                return None
            
            df = pd.read_csv(output_csv)
            logger.info(f"✅ Extracted {len(df)} flows with {len(df.columns)} features")
            
            return df
        
        except Exception as e:
            logger.error(f"❌ Error extracting features: {e}")
            return None
    
    def get_latest_pcaps(self, count=1):
        """Get latest N pcap files from Snort log directory"""
        
        # Try common Snort log locations
        snort_log_dirs = [
            "/data/pcaps",
            "/var/log/snort",
            "/var/log/suricata",
            "/snort/logs"
        ]
        
        pcap_files = []
        for log_dir in snort_log_dirs:
            if os.path.exists(log_dir):
                pcap_files.extend(glob.glob(os.path.join(log_dir, "*.pcap")))
                pcap_files.extend(glob.glob(os.path.join(log_dir, "**/*.pcap"), recursive=True))
        
        if not pcap_files:
            logger.warning(f"⚠️  No pcap files found in {snort_log_dirs}")
            return []
        
        # Sort by modification time (newest first)
        pcap_files = sorted(pcap_files, key=os.path.getmtime, reverse=True)
        
        logger.info(f"📂 Found {len(pcap_files)} pcap files, selecting latest {count}")
        
        return pcap_files[:count]
    
    def extract_batch(self, pcap_files):
        """Extract features from multiple pcap files and combine"""
        
        all_dfs = []
        
        for pcap_file in pcap_files:
            df = self.extract_from_pcap(pcap_file)
            if df is not None:
                all_dfs.append(df)
        
        if not all_dfs:
            logger.error("❌ No features extracted from any pcap file")
            return None
        
        # Combine all dataframes
        combined_df = pd.concat(all_dfs, ignore_index=True)
        logger.info(f"✅ Combined {len(all_dfs)} pcap files -> {len(combined_df)} flows")
        
        return combined_df
    
    def get_real_features_for_inference(self, latest_count=1):
        """
        Main entry point for inference
        Returns: DataFrame ready for model inference, or None if error
        """
        
        logger.info(f"🔍 Getting real features for inference (latest {latest_count} pcaps)...")
        
        # Get latest pcap files
        pcap_files = self.get_latest_pcaps(latest_count)
        
        if not pcap_files:
            logger.error("❌ No pcap files available")
            return None
        
        # Extract features
        df = self.extract_batch(pcap_files)
        
        return df


if __name__ == '__main__':
    extractor = RealFeatureExtractor()
    
    # Test: extract from latest pcap
    df = extractor.get_real_features_for_inference(latest_count=1)
    
    if df is not None:
        print(f"\n✅ Success! Shape: {df.shape}")
        print(df.head())
    else:
        print("❌ Failed to extract features")
