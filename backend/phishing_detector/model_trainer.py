import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
import joblib
from feature_extractor import extract

def main():
    import os
    current_dir = os.path.dirname(os.path.abspath(__file__))
    csv_path = os.path.join(current_dir, "sample_urls.csv")
    df = pd.read_csv(csv_path)
    print("Loaded dataset with shape:", df.shape)

    print("Extracting features...")
    X = pd.DataFrame([extract(url) for url in df.url])
    y = df.label

    n_samples = len(y)
    n_classes = y.nunique()
    min_test_size = n_classes / n_samples
    test_size = max(0.5, min_test_size)  # Make sure test set large enough

    try:
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=42, stratify=y
        )
    except ValueError as e:
        print(f"Stratified split failed: {e}")
        print("Retrying without stratify and with test_size=0.5")
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.5, random_state=42, stratify=None
        )

    print("Training set:", X_train.shape, "Test set:", X_test.shape)

    clf = RandomForestClassifier(n_estimators=100, random_state=42)
    clf.fit(X_train, y_train)

    accuracy = clf.score(X_test, y_test)
    print(f"Accuracy: {accuracy:.4f}")

    joblib.dump({"model": clf, "columns": X.columns.tolist()}, "model.pkl")
    print("Model and columns saved to model.pkl.")

if __name__ == "__main__":
    main()
