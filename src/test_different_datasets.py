# src/test_different_datasets.py

# --- Добавляем папку src в sys.path ---
# Это позволяет импортировать модули из src как обычные пакеты
import sys
import os
sys.path.append(os.path.dirname(__file__))  # Добавляем текущую папку (src) в путь
sys.path.append(os.path.dirname(os.path.dirname(__file__)))  # Добавляем корень проекта

import pandas as pd
import joblib
from data_loader import load_dataset  # Теперь можно импортировать напрямую
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

PROJECT_ROOT = os.path.dirname(os.path.dirname(__file__))  # Папка ddos_detector
MODEL_PATH = os.path.join(PROJECT_ROOT, "models", "best_model.pkl")
DATASETS_DIR = os.path.join(PROJECT_ROOT, "data")

model = joblib.load(MODEL_PATH)
print(f"✅ Загружена модель: {type(model).__name__}")

# Список датасетов для тестирования
dataset_files = [
    "DrDoS_UDP.csv",
    "DrDoS_DNS.csv",
    "DrDoS_NTP.csv",
]

results = []

for filename in dataset_files:
    filepath = os.path.join(DATASETS_DIR, filename)
    if not os.path.exists(filepath):
        print(f"⚠️ Файл не найден: {filepath} — пропускаем.")
        continue

    print(f"\n🔍 Тестируем на датасете: {filename}")
    df = load_dataset(filepath)
    if df is None:
        print(f"❌ Не удалось загрузить {filename} — пропускаем.")
        continue

    # Подготовка признаков (все, кроме Label)
    X = df.drop(columns=['Label'])
    y_true = df['Label']

    # Предсказание
    y_pred = model.predict(X)

    # Метрики
    acc = accuracy_score(y_true, y_pred)
    prec = precision_score(y_true, y_pred, pos_label='DDoS', average='binary')
    rec = recall_score(y_true, y_pred, pos_label='DDoS', average='binary')
    f1 = f1_score(y_true, y_pred, pos_label='DDoS', average='binary')

    results.append({
        'Dataset': filename,
        'Accuracy': acc,
        'Precision': prec,
        'Recall': rec,
        'F1': f1
    })

    print(f"   Accuracy: {acc:.4f}")
    print(f"   Precision: {prec:.4f}")
    print(f"   Recall: {rec:.4f}")
    print(f"   F1: {f1:.4f}")

# Вывод итоговой таблицы
if results:
    results_df = pd.DataFrame(results)
    print("\n📊 Сводная таблица метрик по датасетам:")
    print(results_df.to_string(index=False))
else:
    print("\n❌ Ни один из датасетов не был протестирован.")