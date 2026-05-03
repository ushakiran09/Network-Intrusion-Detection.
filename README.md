# Network Intrusion Detection System (NIDS) Pipeline

## Overview
This repository contains a comprehensive Network Intrusion Detection System (NIDS) data pipeline and machine learning architecture, designed to detect anomalies in network traffic with high precision.

---

## Architecture Phases

### Phase 1: Data Extraction & Transformation
- **Initial Extraction**: Raw network traffic data was extracted from the **CTU-13 Botnet** dataset.
- **Feature Integration**: Merged standard **CIC (Canadian Institute for Cybersecurity)** data metrics to enrich traffic profiles.
- **Host-Based Conversion**: Transformed flow-based records (individual connections) into **host-based records** by aggregating traffic by Source IP (`src_ip`). This creates a behavioral profile for each machine on the network.

### Phase 2: Zeek Feature Engineering & Computation
- **Contextual Zeek Data**: Processed Zeek connection logs for deeper network context.
- **Computation Matrix**: Utilized `pd.crosstab` to calculate the exact count of specific connection states (e.g., `S0`, `SF`, `REJ`) initiated by each Source IP.

### Phase 3: Dataset Integration & Preprocessing
- **The Master Merge**: Merged host-based Flow data and host-based Zeek data based on matching Source IPs.
- **Handling Missing Data**: Missing Zeek monitoring data for existing Flow hosts was filled with zeros to preserve all records.
- **Text to Math**: Categorical features were converted into binary numerical columns using **One-Hot Encoding**.
- **Scaling**: The dataset was split 80/20 (Training/Testing) and normalized using `StandardScaler`.

### Phase 4: Machine Learning Architecture (Stacked Generalization)
The system utilizes a **Stacking Classifier** with three distinct models:
1. **Base Model 1 (Neural Network)**: An MLP Classifier for deep, non-linear pattern recognition in high-dimensional data.
2. **Base Model 2 (SVM)**: A Support Vector Machine to establish strict mathematical boundaries between "Normal" and "Attack" traffic.
3. **The Meta-Model (XGBoost)**: Acts as the final "Judge," evaluating both raw data (via `passthrough=True`) and predictions from the base models to make the final authoritative classification.

### Phase 5: Fine-Tuning & Optimization
- **Imbalance Handling**: Model weighting applied to handle class imbalance (attack vs. normal traffic).
- **Threshold Tuning**: Increased decision threshold (e.g., from 0.5 to 0.7) to minimize False Alarms, ensuring high confidence before triggering alerts.

### Phase 6: Model Export & Preservation
The following components are preserved for production deployment using `joblib`:
- `model1_scaler.joblib`: The mathematical scaler required for preprocessing future raw traffic.
- `model1.joblib`: The final trained Stacking Classifier (NN + SVM + XGBoost logic).

---

## File Structure
- `Host_Based_Flow_Dataset.csv`: Aggregated flow metrics.
- `Host_Based_Zeek_Dataset.csv`: Computed Zeek connection states.
- `host_data_processor.py`: Python script for data transformation and preprocessing.
- `notebook.ipynb`: Jupyter Notebook containing the full pipeline execution and analysis.
- `model1.joblib`: Trained machine learning model.
- `model1_scalar.joblib`: Scaler for data normalization.

## How to Use
1. Ensure all dependencies are installed (`pandas`, `scikit-learn`, `xgboost`, `joblib`).
2. Load the scaler and model using `joblib`.
3. Preprocess new network traffic using the logic in `host_data_processor.py`.
4. Run predictions to detect potential network intrusions.
