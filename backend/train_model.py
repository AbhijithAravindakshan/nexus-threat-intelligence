import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
import joblib

print("Step 1: Loading dataset...")
df = pd.read_csv(r"C:\threat-detection\dataset\KDDTrain+.csv")

print("Columns found:", df.columns.tolist())
print("Shape:", df.shape)

# The last two columns are label and difficulty
label_col = df.columns[-2]
diff_col = df.columns[-1]

print("Step 2: Preparing labels...")
df["target"] = df[label_col].apply(
    lambda x: "Normal" if str(x).strip().lower() == "normal" else "Attack"
)

print("Label counts:")
print(df["target"].value_counts())

print("Step 3: Encoding text columns...")
text_cols = df.select_dtypes(include=["object"]).columns.tolist()
text_cols = [c for c in text_cols if c != "target" and c != label_col]

encoders = {}
for col in text_cols:
    le = LabelEncoder()
    df[col] = le.fit_transform(df[col].astype(str))
    encoders[col] = le
    print("  Encoded:", col)

print("Step 4: Splitting data...")
X = df.drop(["target", label_col, diff_col], axis=1)
y = df["target"]

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)
print("Training rows:", len(X_train))
print("Testing rows:", len(X_test))

print("Step 5: Training AI model... (this takes 1-3 minutes)")
model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)
model.fit(X_train, y_train)

print("Step 6: Testing accuracy...")
y_pred = model.predict(X_test)
acc = accuracy_score(y_test, y_pred)
print("")
print("=============================")
print(f"  ACCURACY: {acc*100:.2f}%")
print("=============================")
print("")
print(classification_report(y_test, y_pred))

print("Step 7: Saving model...")
joblib.dump(model, r"C:\threat-detection\backend\model.pkl")
joblib.dump(encoders, r"C:\threat-detection\backend\encoders.pkl")
joblib.dump(list(X.columns), r"C:\threat-detection\backend\features.pkl")

print("")
print("SUCCESS! Your AI model is saved and ready.")
print("Files saved:")
print("  - C:\\threat-detection\\backend\\model.pkl")
print("  - C:\\threat-detection\\backend\\encoders.pkl")
print("  - C:\\threat-detection\\backend\\features.pkl")