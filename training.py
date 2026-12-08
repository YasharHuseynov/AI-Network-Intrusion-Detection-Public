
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

# ==========================================
# 1. CONFIGURATION
# ==========================================

os.makedirs("models", exist_ok=True)
os.makedirs("results", exist_ok=True)

TRAIN_PATH = "dataset/UNSW_NB15_training-set.csv"
TEST_PATH = "dataset/UNSW_NB15_testing-set.csv"

# ==========================================
# 2. LOAD DATA
# ==========================================

train = pd.read_csv(TRAIN_PATH)
test = pd.read_csv(TEST_PATH)

train.columns = train.columns.str.strip()
test.columns = test.columns.str.strip()

# ==========================================
# 3. PREPARE ATTACK CATEGORIES
# ==========================================

def prepare_labels(df):

    labels = df["attack_cat"].fillna("").astype(str).str.strip()

    normal_mask = (
        (pd.to_numeric(df["label"]) == 0)
        | labels.str.lower().isin(["", "-", "normal", "nan"])
    )

    labels.loc[normal_mask] = "Normal"

    return labels


y_train = prepare_labels(train)
y_test = prepare_labels(test)

print("Training categories:")
print(y_train.value_counts())

print("\nTesting categories:")
print(y_test.value_counts())

# ==========================================
# 4. PREPARE FEATURES
# ==========================================

drop_columns = ["id", "label", "attack_cat"]

X_train = train.drop(
    columns=drop_columns,
    errors="ignore"
)

X_test = test.drop(
    columns=drop_columns,
    errors="ignore"
)

X_test = X_test.reindex(columns=X_train.columns)

X_train = X_train.replace([np.inf, -np.inf], np.nan)
X_test = X_test.replace([np.inf, -np.inf], np.nan)

# ==========================================
# 5. FEATURE TYPES
# ==========================================

numeric_features = X_train.select_dtypes(
    include=np.number
).columns.tolist()

categorical_features = X_train.select_dtypes(
    exclude=np.number
).columns.tolist()

# ==========================================
# 6. PREPROCESSING
# ==========================================

numeric_transformer = Pipeline([
    ("imputer", SimpleImputer(strategy="median"))
])

categorical_transformer = Pipeline([
    ("imputer", SimpleImputer(strategy="most_frequent")),
    ("encoder", OneHotEncoder(handle_unknown="ignore"))
])

preprocessor = ColumnTransformer([
    ("numeric", numeric_transformer, numeric_features),
    ("categorical", categorical_transformer, categorical_features)
])

# ==========================================
# 7. RANDOM FOREST
# ==========================================

model = Pipeline([
    ("preprocessing", preprocessor),
    ("classifier", RandomForestClassifier(
        n_estimators=150,
        max_depth=25,
        min_samples_leaf=2,
        class_weight="balanced_subsample",
        random_state=42,
        n_jobs=-1
    ))
])

# ==========================================
# 8. TRAIN
# ==========================================

print("\nStarting multiclass training...")

model.fit(X_train, y_train)

print("Training completed!")

# ==========================================
# 9. PREDICTION
# ==========================================

predictions = model.predict(X_test)

# ==========================================
# 10. EVALUATION
# ==========================================

accuracy = accuracy_score(y_test, predictions)

precision = precision_score(
    y_test,
    predictions,
    average="macro",
    zero_division=0
)

recall = recall_score(
    y_test,
    predictions,
    average="macro",
    zero_division=0
)

f1 = f1_score(
    y_test,
    predictions,
    average="macro",
    zero_division=0
)

print("\nMULTICLASS PERFORMANCE")

print("Accuracy:", accuracy)
print("Macro Precision:", precision)
print("Macro Recall:", recall)
print("Macro F1:", f1)

print("\nClassification Report:")

print(classification_report(
    y_test,
    predictions,
    zero_division=0
))

# ==========================================
# 11. CONFUSION MATRIX
# ==========================================

classes = sorted(
    set(y_train.unique()) | set(y_test.unique())
)

cm = confusion_matrix(
    y_test,
    predictions,
    labels=classes
)

plt.figure(figsize=(12, 9))

sns.heatmap(
    cm,
    annot=True,
    fmt="d",
    cmap="Blues",
    xticklabels=classes,
    yticklabels=classes
)

plt.title("Multiclass Attack Classification")
plt.xlabel("Predicted")
plt.ylabel("Actual")
plt.xticks(rotation=45)
plt.yticks(rotation=0)
plt.tight_layout()

plt.savefig(
    "results/multiclass_confusion_matrix.png"
)

plt.close()

# ==========================================
# 12. FEATURE IMPORTANCE
# ==========================================

classifier = model.named_steps["classifier"]

feature_names = (
    model.named_steps["preprocessing"]
    .get_feature_names_out()
)

importance = pd.DataFrame({
    "Feature": feature_names,
    "Importance": classifier.feature_importances_
}).sort_values(
    "Importance",
    ascending=False
)

importance.head(20).to_csv(
    "results/multiclass_feature_importance.csv",
    index=False
)

# ==========================================
# 13. SAVE MODEL
# ==========================================

joblib.dump(
    {
        "model": model,
        "features": X_train.columns.tolist(),
        "classes": list(model.classes_),
        "model_type": "multiclass",
        "dataset": "UNSW-NB15"
    },
    "models/multiclass_model.pkl"
)

print("\nMulticlass model saved successfully!")

print("\nAll operations completed!")
