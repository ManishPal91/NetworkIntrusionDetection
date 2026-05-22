import pandas as pd
import numpy as np
import joblib
import json
import os
from sklearn.model_selection import train_test_split
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.metrics import classification_report, accuracy_score, precision_recall_fscore_support, confusion_matrix
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.svm import SVC

def train_and_evaluate_models(dataset_path='backend/network_traffic_dataset.csv', models_dir='backend/models'):
    print("Loading dataset...")
    if not os.path.exists(dataset_path):
        raise FileNotFoundError(f"Dataset not found at {dataset_path}. Please run dataset_generator.py first.")
    
    df = pd.read_csv(dataset_path)
    
    # Split features and target
    X = df.drop(columns=['label'])
    y = df['label']
    
    # Define categorical and numerical features
    categorical_cols = ['protocol_type', 'service', 'flag']
    numerical_cols = [col for col in X.columns if col not in categorical_cols]
    
    # Categorical and numerical preprocessor pipelines
    preprocessor = ColumnTransformer(
        transformers=[
            ('num', StandardScaler(), numerical_cols),
            ('cat', OneHotEncoder(handle_unknown='ignore'), categorical_cols)
        ]
    )
    
    # Split data into train and test sets
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    
    # Define models to train
    models = {
        'random_forest': RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1),
        'decision_tree': DecisionTreeClassifier(max_depth=10, random_state=42),
        'svm': SVC(kernel='rbf', probability=True, random_state=42) # probability=True is useful for confidence levels
    }
    
    metrics_summary = {}
    os.makedirs(models_dir, exist_ok=True)
    
    # Ensure standard classes are mapped consistently
    unique_classes = sorted(y.unique().tolist())
    
    for model_name, clf in models.items():
        print(f"Training {model_name}...")
        
        # Build complete pipeline
        pipeline = Pipeline(steps=[
            ('preprocessor', preprocessor),
            ('classifier', clf)
        ])
        
        # Fit model
        pipeline.fit(X_train, y_train)
        
        # Predict and evaluate
        y_pred = pipeline.predict(X_test)
        
        # Calculate overall metrics
        accuracy = accuracy_score(y_test, y_pred)
        precision, recall, f1, _ = precision_recall_fscore_support(y_test, y_pred, average='weighted')
        
        # Detailed metrics per class
        report = classification_report(y_test, y_pred, output_dict=True)
        
        # Confusion matrix
        cm = confusion_matrix(y_test, y_pred, labels=unique_classes)
        
        print(f"{model_name} Accuracy: {accuracy:.4f}, F1-score: {f1:.4f}")
        
        # Save trained pipeline
        model_path = os.path.join(models_dir, f"{model_name}.joblib")
        joblib.dump(pipeline, model_path)
        
        # Save metrics
        metrics_summary[model_name] = {
            'accuracy': float(accuracy),
            'precision': float(precision),
            'recall': float(recall),
            'f1_score': float(f1),
            'classes': unique_classes,
            'confusion_matrix': cm.tolist(),
            'class_report': report
        }
    
    # Save metrics JSON file
    metrics_file = os.path.join(models_dir, 'metrics.json')
    with open(metrics_file, 'w') as f:
        json.dump(metrics_summary, f, indent=4)
        
    print(f"Training complete. Models and metrics saved to {models_dir}/")

if __name__ == '__main__':
    train_and_evaluate_models()
