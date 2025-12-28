#!/usr/bin/env python3
"""
HTTP Anomaly Detector - Unsupervised Learning
Detects HTTP application-layer attacks using behavioral anomaly detection
No labeled data required - learns from benign baseline
"""

import numpy as np
import pickle
import logging
from pathlib import Path
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

logger = logging.getLogger(__name__)

class HTTPAnomalyDetector:
    """
    Unsupervised anomaly detection for HTTP traffic
    Uses Isolation Forest to detect behavioral anomalies
    """
    
    def __init__(self, contamination=0.05, model_path='http_anomaly_model.pkl'):
        self.contamination = contamination  # Expected % of anomalies
        self.model = None
        self.scaler = StandardScaler()
        self.model_path = Path(model_path)
        self.is_trained = False
        
        # Feature names (must match http_feature_extractor)
        self.feature_names = [
            'H1_request_count', 'H2_request_rate', 'H3_post_get_ratio',
            'H4_request_size_variance', 'H5_response_size_variance',
            'H6_req_resp_ratio', 'H7_uri_length_proxy', 'H8_irt_mean',
            'H9_irt_cv', 'H10_connection_reuse', 'H11_syn_to_data_ratio',
            'H12_retransmission_rate', 'H13_zero_window_count',
            'H14_fin_rst_ratio', 'H15_session_duration',
            'H16_payload_uniformity', 'H17_unique_dst_ports',
            'H18_flows_per_second', 'H19_bandwidth',
            'H20_failed_conn_ratio', 'H21_dst_ip_cardinality',
            'H22_packet_size_entropy'
        ]
        
        # Try to load existing model
        self._load_model()
    
    def train_baseline(self, benign_features_list):
        """
        Train on benign HTTP traffic features
        benign_features_list: list of feature dicts from benign flows
        """
        if len(benign_features_list) < 100:
            logger.warning(f"Only {len(benign_features_list)} samples for training. Need 100+ for reliable baseline.")
            # Use default simple model
            self.model = IsolationForest(
                n_estimators=50,
                contamination=self.contamination,
                random_state=42,
                max_samples='auto'
            )
            return
        
        # Convert to feature matrix
        X = []
        for features in benign_features_list:
            vector = [features.get(f, 0) for f in self.feature_names]
            X.append(vector)
        
        X = np.array(X)
        
        # Handle inf/nan values
        X = np.nan_to_num(X, nan=0.0, posinf=1e6, neginf=-1e6)
        
        # Scale features
        X_scaled = self.scaler.fit_transform(X)
        
        # Train Isolation Forest
        self.model = IsolationForest(
            n_estimators=100,
            contamination=self.contamination,
            random_state=42,
            max_samples=min(256, len(X)),
            bootstrap=True
        )
        
        self.model.fit(X_scaled)
        self.is_trained = True
        
        logger.info(f"Trained HTTP anomaly detector on {len(X)} benign samples")
        
        # Save model
        self._save_model()
    
    def predict_anomaly(self, http_features):
        """
        Predict if HTTP flow is anomalous
        Returns: (is_anomaly, anomaly_score, confidence)
        """
        if not self.is_trained and self.model is None:
            # Fallback: use heuristic-based detection
            return self._heuristic_detection(http_features)
        
        # Convert features to vector
        feature_vector = [http_features.get(f, 0) for f in self.feature_names]
        X = np.array([feature_vector])
        
        # Handle inf/nan
        X = np.nan_to_num(X, nan=0.0, posinf=1e6, neginf=-1e6)
        
        # Scale
        X_scaled = self.scaler.transform(X)
        
        # Predict (-1 = anomaly, 1 = normal)
        prediction = self.model.predict(X_scaled)[0]
        
        # Anomaly score (higher = more anomalous)
        # score_samples returns negative values, we invert
        raw_score = -self.model.score_samples(X_scaled)[0]
        
        # Normalize to 0-1 range (approximate)
        anomaly_score = min(max(raw_score / 2.0, 0), 1.0)
        
        is_anomaly = prediction == -1 or anomaly_score > 0.6
        
        return is_anomaly, anomaly_score, anomaly_score
    
    def _heuristic_detection(self, http_features):
        """
        Fallback heuristic-based detection when model not trained
        Returns: (is_anomaly, score, confidence)
        """
        score = 0.0
        
        # High request rate
        if http_features.get('H2_request_rate', 0) > 10:
            score += 0.3
        
        # Large URI (potential injection)
        if http_features.get('H7_uri_length_proxy', 0) > 500:
            score += 0.2
        
        # High request/response imbalance
        if http_features.get('H6_req_resp_ratio', 0) > 5:
            score += 0.2
        
        # Low IRT coefficient (automated)
        if http_features.get('H9_irt_cv', 1.0) < 0.3:
            score += 0.15
        
        # High retransmissions
        if http_features.get('H12_retransmission_rate', 0) > 0.1:
            score += 0.15
        
        is_anomaly = score > 0.5
        return is_anomaly, score, score
    
    def classify_attack_type(self, http_features, anomaly_score):
        """
        🎯 Enhanced Attack Classification with Non-Overlapping Heuristics
        
        Decision Order (strictest to most general):
        1. Infiltration - Data exfiltration patterns
        2. Botnet - Periodic beaconing behavior
        3. WebAttack - Application-layer exploits (SQLi, XSS, LFI)
        4. Bruteforce - Repeated auth attempts
        5. DDoS - Multi-source flooding (high volume)
        6. DoS - Single-source flooding
        """
        if anomaly_score < 0.3:
            return 'Benign'
        
        # Extract all relevant features
        H1 = http_features.get('H1_request_count', 0)         # Total requests
        H2 = http_features.get('H2_request_rate', 0)          # Req/sec
        H3 = http_features.get('H3_post_get_ratio', 0)        # POST/GET ratio
        H4 = http_features.get('H4_request_size_variance', 0) # Request size variance
        H5 = http_features.get('H5_response_size_variance', 0)# Response variance
        H6 = http_features.get('H6_req_resp_ratio', 0)        # Request/Response ratio
        H7 = http_features.get('H7_uri_length_proxy', 0)      # Avg URI length
        H8 = http_features.get('H8_irt_mean', 0)              # Inter-request time mean
        H9 = http_features.get('H9_irt_cv', 1.0)              # IRT coefficient of variation
        H10 = http_features.get('H10_connection_reuse', 0)    # Connection reuse
        H12 = http_features.get('H12_retransmission_rate', 0) # Retransmit rate
        H15 = http_features.get('H15_session_duration', 0)    # Flow duration
        H17 = http_features.get('H17_unique_dst_ports', 0)    # Unique ports
        H18 = http_features.get('H18_flows_per_second', 0)    # New flows/sec
        H19 = http_features.get('H19_bandwidth', 0)           # Total bytes
        H21 = http_features.get('H21_dst_ip_cardinality', 0)  # Unique destinations
        
        # === PRIORITY 1: INFILTRATION / DATA EXFILTRATION ===
        # Pattern: Large outbound data, response-dominant (H6 < 1), sustained session
        if H19 > 500000 and H6 < 0.7 and H15 > 30:
            # Large data transfer with more responses than requests = download/exfil
            if H5 > 10000:  # High response variance = file transfer
                return 'Infiltration'
        
        # Pattern: Large POST uploads (data upload/command injection)
        if H3 > 2.0 and H7 > 800 and H19 > 200000:
            # Heavy POST with large URIs and big payloads = data upload
            return 'Infiltration'
        
        # === PRIORITY 2: BOTNET BEHAVIOR ===
        # Pattern: Periodic beaconing - regular intervals, low volume, persistent
        if H15 > 120 and H1 < 30 and 0.15 < H9 < 0.4:
            # Long duration, few requests, low IRT variance = beaconing
            if H8 > 2.0:  # Slow periodic (beacon every 2+ sec)
                return 'Botnet'
        
        # Pattern: C&C callback - multiple destinations, regular pattern
        if H21 > 3 and H15 > 60 and H1 < 50 and H9 < 0.5:
            # Connects to multiple IPs with automated timing = botnet scan
            return 'Botnet'
        
        # === PRIORITY 3: WEB APPLICATION ATTACKS ===
        # Pattern: SQLi/XSS/LFI - Abnormal URI lengths, high variance, exploratory
        if H7 > 500 and H4 > 300:
            # Very long URIs with high variance = injection attempts
            if H9 > 0.5:  # Manual/semi-automated (human-like timing)
                return 'WebAttack'
        
        # Pattern: Directory traversal / LFI - Many small varied requests
        if H1 > 20 and H1 < 100 and H4 > 200 and H7 > 300:
            # Moderate count, high variance, long URIs = web exploitation
            if H3 < 0.5:  # GET-heavy (typical for path traversal)
                return 'WebAttack'
        
        # Pattern: XSS/CSRF probing - POST-heavy with medium URIs
        if H3 > 1.0 and 200 < H7 < 600 and H4 > 150:
            # POST-dominant with varied medium URIs = web attack
            return 'WebAttack'
        
        # === PRIORITY 4: BRUTEFORCE ===
        # Pattern: Repeated auth attempts - Many POSTs, automated, short URIs
        if H1 > 25 and H3 > 1.2 and H9 < 0.35:
            # Many requests, POST-heavy, low timing variance = brute force
            if H7 < 300:  # Short URIs (login endpoints typically short)
                if H15 < 120:  # Not prolonged (bruteforce is fast)
                    return 'Bruteforce'
        
        # Pattern: Credential stuffing - High request count, automated, same endpoint
        if H1 > 50 and H10 > 5 and H9 < 0.3:
            # Many requests, connection reuse, automated = credential attack
            if H2 > 5:  # Reasonably fast
                return 'Bruteforce'
        
        # === PRIORITY 5: DDoS (DISTRIBUTED) ===
        # Pattern: Extreme volume, multiple sources/ports, flooding
        if H2 > 80 or H1 > 300:
            # Very high rate or count = flood attack
            if H21 > 1 or H17 > 5:
                # Multiple sources/ports = distributed
                return 'DDoS'
        
        # Pattern: Amplification attack - High req/resp imbalance, many destinations
        if H6 > 15 and H21 > 2 and H1 > 100:
            # Many unanswered requests to multiple targets = DDoS
            return 'DDoS'
        
        # === PRIORITY 6: DoS (SINGLE-SOURCE) ===
        # Pattern: High-rate flooding from single source
        if H2 > 40 and H1 > 80:
            # High rate, moderate-high count
            if H21 <= 1 and H17 <= 3:
                # Single target, few ports = single-source DoS
                return 'DoS'
        
        # Pattern: Slowloris/Slow POST - Long duration, imbalanced, low completion
        if H15 > 60 and H6 > 8 and H12 > 0.05:
            # Sustained session, many unanswered, retransmits = slow attack
            if H2 < 10:  # Slow rate (not flood)
                return 'DoS'
        
        # === FALLBACK: DEFAULT TO WEBATTACK ===
        # If anomalous but doesn't match specific patterns, assume web-layer issue
        # (most HTTP anomalies are application-layer attacks)
        return 'WebAttack'
    
    def get_classification_features(self, http_features, attack_type):
        """
        📊 Return key features that determined the classification
        Useful for explainability and debugging
        """
        feature_dict = {
            'H1_request_count': http_features.get('H1_request_count', 0),
            'H2_request_rate': http_features.get('H2_request_rate', 0),
            'H3_post_get_ratio': http_features.get('H3_post_get_ratio', 0),
            'H6_req_resp_ratio': http_features.get('H6_req_resp_ratio', 0),
            'H7_uri_length_proxy': http_features.get('H7_uri_length_proxy', 0),
            'H9_irt_cv': http_features.get('H9_irt_cv', 1.0),
            'H15_session_duration': http_features.get('H15_session_duration', 0),
            'H19_bandwidth': http_features.get('H19_bandwidth', 0),
        }
        
        # Add attack-specific reasoning
        reasoning = ""
        if attack_type == 'Infiltration':
            reasoning = f"Large data ({feature_dict['H19_bandwidth']/1024:.1f}KB), " \
                       f"response-dominant (ratio={feature_dict['H6_req_resp_ratio']:.2f})"
        elif attack_type == 'Botnet':
            reasoning = f"Periodic (IRT_CV={feature_dict['H9_irt_cv']:.3f}), " \
                       f"sustained ({feature_dict['H15_session_duration']:.0f}s)"
        elif attack_type == 'WebAttack':
            reasoning = f"Long URI ({feature_dict['H7_uri_length_proxy']:.0f}), " \
                       f"exploratory pattern"
        elif attack_type == 'Bruteforce':
            reasoning = f"Automated (IRT_CV={feature_dict['H9_irt_cv']:.3f}), " \
                       f"POST-heavy ({feature_dict['H3_post_get_ratio']:.2f})"
        elif attack_type == 'DDoS':
            reasoning = f"High volume ({feature_dict['H1_request_count']} reqs, " \
                       f"{feature_dict['H2_request_rate']:.1f} req/s)"
        elif attack_type == 'DoS':
            reasoning = f"Flooding ({feature_dict['H2_request_rate']:.1f} req/s), " \
                       f"single-source"
        
        return feature_dict, reasoning
    
    def _save_model(self):
        """Save trained model and scaler to disk"""
        try:
            with open(self.model_path, 'wb') as f:
                pickle.dump({
                    'model': self.model,
                    'scaler': self.scaler,
                    'is_trained': self.is_trained,
                    'contamination': self.contamination
                }, f)
            logger.info(f"Saved HTTP anomaly model to {self.model_path}")
        except Exception as e:
            logger.error(f"Failed to save model: {e}")
    
    def _load_model(self):
        """Load pre-trained model if exists"""
        if self.model_path.exists():
            try:
                with open(self.model_path, 'rb') as f:
                    data = pickle.load(f)
                    self.model = data['model']
                    self.scaler = data['scaler']
                    self.is_trained = data.get('is_trained', False)
                    self.contamination = data.get('contamination', 0.05)
                logger.info(f"Loaded HTTP anomaly model from {self.model_path}")
            except Exception as e:
                logger.warning(f"Could not load model: {e}")
                self.is_trained = False
        else:
            logger.info("No pre-trained model found, will use heuristic detection")
