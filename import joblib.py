import joblib
features = joblib.load("models/feature_names.pkl")
print("Количество признаков:", len(features))
print("Первые 81 признаков:", features[:81])