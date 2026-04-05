#!/usr/bin/env python3
import pickle
import numpy as np
import pandas as pd
import sys
import json
from pathlib import Path


class AttackPredictor:
    def __init__(self, model_path='models/ml/catboost_model.pkl',
                 scaler_path='models/ml/scaler.pkl',
                 label_encoder_path='models/ml/label_encoder.pkl'):
        self.model_path = Path(model_path)
        self.scaler_path = Path(scaler_path)
        self.label_encoder_path = Path(label_encoder_path)
        self.load_model()

    def load_model(self):
        try:
            with open(self.scaler_path, 'rb') as f:
                self.scaler = pickle.load(f)
            print(f"✅ Loaded scaler from {self.scaler_path}", file=sys.stderr)

            with open(self.label_encoder_path, 'rb') as f:
                self.label_encoder = pickle.load(f)
            print(f"✅ Loaded label encoder from {self.label_encoder_path}", file=sys.stderr)

            if self.model_path.exists():
                with open(self.model_path, 'rb') as f:
                    self.model = pickle.load(f)
                print(f"✅ Loaded model from {self.model_path}", file=sys.stderr)
            else:
                self.model = None
                print(f"⚠️ Model file not found, using rule-based fallback", file=sys.stderr)
        except Exception as e:
            print(f"❌ Error loading model components: {e}", file=sys.stderr)
            raise

    # ================================================================
    # ✅ Helper — آمن على أي نوع بيانات (string, int, float, None)
    # ================================================================
    def _is_bad_value(self, v):
        """بيرجع True لو القيمة NaN أو inf أو مش رقم"""
        try:
            return bool(pd.isna(v)) or bool(np.isinf(float(v)))
        except (TypeError, ValueError):
            return False  # لو string عادي → سيبه زي ما هو

    def _clean_value(self, v):
        """بيرجع قيمة نظيفة مناسبة للـ JSON"""
        if self._is_bad_value(v):
            return 0
        return v.item() if hasattr(v, 'item') else v

    def prepare_features(self, features_df):
        """تنظيف الميزات ومحاذاتها لتطابق الموديل"""
        X = features_df.copy()

        try:
            if hasattr(self.scaler, 'feature_names_in_'):
                expected_features = self.scaler.feature_names_in_
            else:
                expected_features = X.columns.tolist()

            for col in expected_features:
                if col not in X.columns:
                    X[col] = 0

            X = X[expected_features]

        except Exception as e:
            print(f"⚠️ Warning during feature alignment: {e}", file=sys.stderr)

        # ✅ تحويل لأرقام أولاً قبل inf check
        X = X.apply(pd.to_numeric, errors='coerce')
        X = X.fillna(0)
        X = X.replace([np.inf, -np.inf], [1e10, -1e10])

        X_scaled = self.scaler.transform(X)
        return X_scaled

    def predict(self, features_df):
        if self.model is None:
            return self.rule_based_prediction(features_df)

        try:
            X_scaled = self.prepare_features(features_df)
            predictions = self.model.predict(X_scaled)

            if hasattr(self.model, 'predict_proba'):
                probabilities = self.model.predict_proba(X_scaled)
                confidences = np.max(probabilities, axis=1)
            else:
                confidences = np.ones(len(predictions)) * 0.9

            if len(predictions.shape) > 1:
                predictions = predictions.ravel()

            predicted_labels = self.label_encoder.inverse_transform(predictions.astype(int))

            results = []
            for i, (label, conf) in enumerate(zip(predicted_labels, confidences)):
                row_raw_features = features_df.iloc[i].to_dict()

                # ✅ FIXED: clean_features آمن على أي نوع بيانات
                clean_features = {k: self._clean_value(v) for k, v in row_raw_features.items()}

                results.append({
                    'index': i,
                    'prediction': str(label),
                    'confidence': float(conf),
                    'is_attack': str(label).upper() != 'BENIGN',
                    'method': 'ML',
                    'features': clean_features
                })

            return results

        except Exception as e:
            print(f"❌ Prediction error: {e}", file=sys.stderr)
            import traceback
            traceback.print_exc(file=sys.stderr)
            return self.rule_based_prediction(features_df)

    def rule_based_prediction(self, features_df):
        """
        ✅ STRICT BACKUP: قواعد صارمة للـ fallback فقط
        تستخدم فقط في حالات الخطأ أو عدم توفر الموديل
        """
        results = []
        for idx, row in features_df.iterrows():
            attack_type = 'Benign'
            confidence  = 0.5

            if row.get('Fwd Pkts/s', 0) > 20000:
                attack_type = 'DDOS attack-LOIC-UDP'
                confidence  = 0.95

            elif row.get('SYN Flag Cnt', 0) > 100 and row.get('Fwd Pkts/s', 0) > 10000:
                attack_type = 'DDoS attacks-LOIC-HTTP'
                confidence  = 0.93

            elif row.get('Total_Pkts', 0) > 10000:
                attack_type = 'DDOS attack-HOIC'
                confidence  = 0.92

            elif (row.get('Dst Port', 0) == 22 and row.get('SYN Flag Cnt', 0) > 10) or \
                (row.get('SYN Flag Cnt', 0) > 500 and row.get('Total_Pkts', 0) > 1000):
                attack_type = 'SSH-Bruteforce'
                confidence  = 0.90

            elif row.get('Dst Port', 0) == 21 and row.get('SYN Flag Cnt', 0) > 10:
                attack_type = 'FTP-BruteForce'
                confidence  = 0.88

            # ✅ FIXED: clean_features آمن على أي نوع بيانات
            clean_features = {k: self._clean_value(v) for k, v in row.to_dict().items()}

            results.append({
                'index': idx,
                'prediction': attack_type,
                'confidence': confidence,
                'is_attack': attack_type != 'Benign',
                'method': 'Rule-Based (Emergency Fallback)',
                'features': clean_features
            })

        return results

    def predict_from_csv(self, csv_path):
        try:
            df = pd.read_csv(csv_path)
            df.columns = df.columns.str.strip()

            # ✅ شيل Unnamed columns الفاضية اللي بتعمل feature mismatch
            df = df.loc[:, ~df.columns.str.contains('^Unnamed')]
            df = df.dropna(axis=1, how='all')

            # حفظ metadata
            src_ips       = df['_Src_IP'].copy()   if '_Src_IP'   in df.columns else None
            dst_ips       = df['_Dst_IP'].copy()   if '_Dst_IP'   in df.columns else None
            src_ports     = df['_Src_Port'].copy() if '_Src_Port' in df.columns else None
            protocol_data = df['Protocol'].copy()  if 'Protocol'  in df.columns else None

            # إزالة metadata
            metadata_cols = ['_Src_IP', '_Dst_IP', '_Src_Port']
            df_for_model  = df.drop(columns=[c for c in metadata_cols if c in df.columns])

            predictions = self.predict(df_for_model)

            for i, pred in enumerate(predictions):
                if i < len(df):
                    pred['sourceIP'] = str(src_ips.iloc[i])       if src_ips       is not None else 'N/A'
                    pred['destIP']   = str(dst_ips.iloc[i])       if dst_ips       is not None else 'N/A'
                    pred['destPort'] = int(df['Dst Port'].iloc[i]) if 'Dst Port' in df.columns else 0
                    pred['protocol'] = int(protocol_data.iloc[i]) if protocol_data is not None else 0

            total_attacks = sum(1 for p in predictions if p['is_attack'])

            attack_types = {}
            for p in predictions:
                if p['is_attack']:
                    t = p['prediction']
                    attack_types[t] = attack_types.get(t, 0) + 1

            diversity_report = " | ".join([f"{k}: {v}" for k, v in attack_types.items()]) if attack_types else "None"

            print(
                f"📊 Total: {len(predictions)} flows | "
                f"Detected: {total_attacks} attacks | "
                f"Types: {diversity_report}",
                file=sys.stderr
            )

            return json.dumps({
                'success': True,
                'total': len(predictions),
                'attacks': total_attacks,
                'predictions': predictions
            }, indent=2)

        except Exception as e:
            import traceback
            error_details = traceback.format_exc()
            print(f"❌ Error details: {error_details}", file=sys.stderr)
            return json.dumps({
                'success': False,
                'error': str(e),
                'details': error_details
            })


if __name__ == '__main__':
    csv_file = sys.argv[1] if len(sys.argv) > 1 else './testmodel.csv'
    predictor = AttackPredictor()
    print(predictor.predict_from_csv(csv_file))