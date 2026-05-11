# Model Artifacts — Multi-label

Place the following files here after running `notebook/ids_ml_benchmark.ipynb` with multi-label mode:

| File | Description |
|---|---|
| `ids_model_multi.pkl` | Trained multi-label sklearn model |
| `feature_names_multi.pkl` | Ordered list of feature names |
| `encoder_multi.pkl` | MultiLabelBinarizer or LabelEncoder for decoding |
| `scaler_multi.pkl` | StandardScaler fitted on training data |
| `imputer_multi.pkl` | (Optional) SimpleImputer |

These files are excluded from version control (see `.gitignore`) due to size.
