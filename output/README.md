# Model Artifacts — Binary / Multiclass

Place the following files here after running `notebook/ids_ml_benchmark.ipynb`:

| File | Description |
|---|---|
| `ids_model.pkl` | Trained sklearn model (e.g. RandomForestClassifier) |
| `feature_names.pkl` | Ordered list of feature names used during training |
| `encoder.pkl` | LabelEncoder used to decode model predictions |
| `scaler.pkl` | StandardScaler fitted on training data |
| `imputer.pkl` | (Optional) SimpleImputer for handling missing values |

These files are excluded from version control (see `.gitignore`) due to size.
To share them, attach them to a GitHub Release or host on a cloud storage service.
