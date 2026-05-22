import os
import joblib
import pandas as pd
import numpy as np
import json

class ModelManager:
    def __init__(self, models_dir='backend/models'):
        self.models_dir = models_dir
        self.active_model_name = 'random_forest'
        self.models = {}
        self.metrics = {}
        self.load_all_models()
        self.load_metrics()

    def load_all_models(self):
        model_names = ['random_forest', 'decision_tree', 'svm']
        for name in model_names:
            path = os.path.join(self.models_dir, f"{name}.joblib")
            if os.path.exists(path):
                try:
                    self.models[name] = joblib.load(path)
                    print(f"Model '{name}' loaded successfully.")
                except Exception as e:
                    print(f"Error loading model '{name}': {e}")
            else:
                print(f"Model file '{path}' not found. Make sure to run train.py first.")

    def load_metrics(self):
        metrics_path = os.path.join(self.models_dir, 'metrics.json')
        if os.path.exists(metrics_path):
            try:
                with open(metrics_path, 'r') as f:
                    self.metrics = json.load(f)
                print("Model metrics loaded successfully.")
            except Exception as e:
                print(f"Error loading metrics: {e}")
        else:
            print(f"Metrics file '{metrics_path}' not found.")

    def switch_model(self, model_name):
        if model_name in ['random_forest', 'decision_tree', 'svm']:
            if model_name in self.models:
                self.active_model_name = model_name
                return True, f"Switched to {model_name}"
            else:
                return False, f"Model {model_name} is not trained or loaded."
        return False, "Invalid model name."

    def predict(self, packet_dict):
        """
        packet_dict: dict containing key-value pairs matching dataset columns.
        Returns: (predicted_class, confidence_score)
        """
        if not self.models:
            return "Unknown", 0.0
            
        model = self.models.get(self.active_model_name)
        if not model:
            return "Unknown", 0.0
            
        # Convert dictionary to DataFrame with correct column order
        df = pd.DataFrame([packet_dict])
        
        try:
            # Run prediction
            prediction = model.predict(df)[0]
            
            # Run probability if supported
            probabilities = model.predict_proba(df)[0]
            classes = model.classes_
            pred_idx = np.where(classes == prediction)[0][0]
            confidence = float(probabilities[pred_idx])
            
            return prediction, confidence
        except Exception as e:
            print(f"Prediction error using {self.active_model_name}: {e}")
            return "Error", 0.0

    def get_metrics_summary(self):
        return self.metrics

    def get_active_model_info(self):
        return {
            'active_model': self.active_model_name,
            'loaded_models': list(self.models.keys()),
            'available_models': ['random_forest', 'decision_tree', 'svm']
        }
