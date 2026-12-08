import os
import joblib
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import OneHotEncoder
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix
)

# 1. Dataset fayllarini oxu
train = pd.read_csv("dataset/UNSW_NB15_training-set.csv")
test = pd.read_csv("dataset/UNSW_NB15_testing-set.csv")

# 2. Sütun adlarını təmizlə
train.columns = train.columns.str.strip()
test.columns = test.columns.str.strip()

# 3. Label sütununu hazırlamaq
train["label"] = train["label"].astype(str).str.strip()
test["label"] = test["label"].astype(str).str.strip()

y_train = train["label"].astype(int)
y_test = test["label"].astype(int)

# 4. Target və ID sütunlarını modeldən çıxar
drop_columns = ["label", "attack_cat", "id"]

X_train = train.drop(
    columns=drop_columns,
    errors="ignore"
)

X_test = test.drop(
    columns=drop_columns,
    errors="ignore"
)

# 5. Eyni feature-ları eyni ardıcıllıqda saxla
X_test = X_test.reindex(columns=X_train.columns)

# 6. Numeric və categorical sütunları müəyyən et
numeric_features = X_train.select_dtypes(
    include=np.number
).columns.tolist()

categorical_features = X_train.select_dtypes(
    exclude=np.number
).columns.tolist()

print("Numeric features:", len(numeric_features))
print("Categorical features:", len(categorical_features))

# 7. Numeric məlumatların hazırlanması
numeric_transformer = Pipeline([
    ("imputer", SimpleImputer(strategy="median"))
])

# 8. Categorical məlumatların hazırlanması
categorical_transformer = Pipeline([
    ("imputer", SimpleImputer(strategy="most_frequent")),
    ("encoder", OneHotEncoder(handle_unknown="ignore"))
])

# 9. Preprocessing
preprocessor = ColumnTransformer([
    ("num", numeric_transformer, numeric_features),
    ("cat", categorical_transformer, categorical_features)
])

# 10. Machine Learning model
model = Pipeline([
    ("preprocessing", preprocessor),
    ("classifier", RandomForestClassifier(
        n_estimators=150,
        max_depth=20,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1
    ))
])

# 11. Modeli öyrət
print("Model training started...")

model.fit(X_train, y_train)

print("Model training completed!")

# 12. Prediction
y_pred = model.predict(X_test)

# 13. Evaluation
print("\nMODEL PERFORMANCE")

print("Accuracy:",
      accuracy_score(y_test, y_pred))

print("Precision:",
      precision_score(y_test, y_pred, zero_division=0))

print("Recall:",
      recall_score(y_test, y_pred, zero_division=0))

print("F1-score:",
      f1_score(y_test, y_pred, zero_division=0))

print("\nClassification Report:")
print(classification_report(
    y_test,
    y_pred,
    target_names=["Normal", "Attack"],
    zero_division=0
))

# 14. Confusion Matrix
cm = confusion_matrix(y_test, y_pred)

plt.figure(figsize=(7, 5))

sns.heatmap(
    cm,
    annot=True,
    fmt="d",
    cmap="Blues",
    xticklabels=["Normal", "Attack"],
    yticklabels=["Normal", "Attack"]
)

plt.xlabel("Predicted")
plt.ylabel("Actual")
plt.title("Network Intrusion Detection - Confusion Matrix")

plt.tight_layout()
plt.savefig("confusion_matrix.png")
plt.show()

# 15. Modeli yadda saxla
os.makedirs("models", exist_ok=True)

joblib.dump(
    {
        "model": model,
        "features": X_train.columns.tolist()
    },
    "models/intrusion_model.pkl"
)

print("Model saved successfully!")