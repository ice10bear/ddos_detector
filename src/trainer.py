# src/trainer.py
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.svm import SVC
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report
)
from sklearn.model_selection import train_test_split
from sklearn.exceptions import FitFailedWarning
from sklearn.preprocessing import LabelEncoder
import joblib
import os
import sys
import warnings
import xgboost as xgb  # <-- Добавлен импорт
import time  # <-- Добавлен импорт для таймера

# Подавляем FitFailedWarning от scikit-learn для необучаемых моделей (например, SVM на больших данных)
warnings.filterwarnings("ignore", category=FitFailedWarning)
# Подавляем UserWarning от XGBoost
warnings.filterwarnings("ignore", category=UserWarning, module="xgboost")

# --- Настройка путей ---
current_dir = os.path.dirname(__file__)  # Папка src
project_root = os.path.join(current_dir, "..")  # Корень проекта
sys.path.append(project_root)

DATASET_PATH = os.path.join(project_root, "data", "DrDoS_UDP.csv")
MODEL_DIR = os.path.join(project_root, "models")
MODEL_PATH = os.path.join(MODEL_DIR, "best_model.pkl")
FEATURE_NAMES_PATH = os.path.join(MODEL_DIR, "feature_names.pkl")


def evaluate_model(model, X_test, y_test):
    """Оценивает модель на тестовом наборе."""
    y_pred = model.predict(X_test)
    return {
        'accuracy': accuracy_score(y_test, y_pred),
        'precision': precision_score(y_test, y_pred, pos_label='DDoS', average='binary'),
        'recall': recall_score(y_test, y_pred, pos_label='DDoS', average='binary'),
        'f1': f1_score(y_test, y_pred, pos_label='DDoS', average='binary')
    }


def train_and_compare_models():
    """Обучает и сравнивает модели на полном наборе признаков."""
    os.makedirs(MODEL_DIR, exist_ok=True)

    # --- ЗАМЕНЕНО: используем новую функцию из data_loader ---
    try:
        from src.data_loader import load_full_features_dataset
        df = load_full_features_dataset(DATASET_PATH)
        if df is None or df.empty:
            raise ValueError("❌ Не удалось загрузить или подготовить датасет.")
    except Exception as e:
        print(f"❌ Ошибка при загрузке данных через data_loader: {e}")
        return pd.DataFrame()

    # Разделение на признаки и целевую переменную
    X = df.drop(columns=['Label'])
    y = df['Label']
    feature_names = list(X.columns)  # Сохраняем имена признаков

    print(f"✅ Используем {X.shape[1]} признаков для обучения.")
    print(f"   Признаки: {feature_names[:5]}{'...' if len(feature_names) > 5 else ''}")

    # Проверка баланса классов
    class_counts = y.value_counts()
    print(f"\n📊 Баланс классов: {class_counts.to_dict()}")
    if min(class_counts) < 10:
        print("⚠️ Очень малое число примеров одного из классов! Результаты могут быть неточными.")

    # Разделение данных
    try:
        X_train, X_test, y_train, y_test = train_test_split(
            X, y,
            test_size=0.2,
            random_state=42,
            stratify=y if len(y.unique()) > 1 else None  # stratify только если оба класса есть
        )
    except ValueError as ve:
        print(f"⚠️ Stratify недоступен (возможно, один класс): {ve}")
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42
        )

    print(f"\n🧩 Размеры выборок: train={len(X_train)}, test={len(X_test)}")

    # --- НОВОЕ: субдискретизация ---
    # Ограничим количество строк, чтобы обучение проходило быстрее
    MAX_TRAIN_ROWS = 100000
    if len(X_train) > MAX_TRAIN_ROWS:
        # Стратифицированная выборка
        sample_df = pd.concat([X_train, y_train], axis=1)
        # Уменьшаем пропорционально
        X_train, _, y_train, _ = train_test_split(
            X_train, y_train,
            train_size=MAX_TRAIN_ROWS,
            stratify=y_train,
            random_state=42
        )
        print(f"✅ Применена субдискретизация: {len(X_train)} строк.")

    # --- НОВОЕ: Label Encoding для XGBoost ---
    le = LabelEncoder()
    y_train_encoded = le.fit_transform(y_train)
    y_test_encoded = le.transform(y_test)

    # Модели
    models = {
        'RandomForest': RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1),
        'LogisticRegression': LogisticRegression(random_state=42, max_iter=10000, n_jobs=1),  # <-- n_jobs=1
        # 'SVM': SVC(random_state=42, probability=True),  # закомментировано — долго
        'XGBoost': xgb.XGBClassifier(  # <-- раскомментировано
            n_estimators=100,
            max_depth=6,
            learning_rate=0.1,
            random_state=42,
            n_jobs=-1,
            use_label_encoder=False,
            eval_metric='logloss'
        ),
    }

    results = {}

    for name, model in models.items():
        print(f"\n🔍 Обучение {name}...")
        start_time = time.time()  # <-- Засекаем время
        try:
            # XGBoost требует числовые метки
            if name == 'XGBoost':
                model.fit(X_train, y_train_encoded)
                training_time = time.time() - start_time  # <-- Вычисляем время
                # Предсказываем с оригинальными метками
                y_pred_encoded = model.predict(X_test)
                # Преобразуем обратно в строковые метки
                y_pred = le.inverse_transform(y_pred_encoded)
            else:
                model.fit(X_train, y_train)
                training_time = time.time() - start_time  # <-- Вычисляем время
                y_pred = model.predict(X_test)

            # Вычисляем метрики
            metrics = {
                'accuracy': accuracy_score(y_test, y_pred),
                'precision': precision_score(y_test, y_pred, pos_label='DDoS', average='binary'),
                'recall': recall_score(y_test, y_pred, pos_label='DDoS', average='binary'),
                'f1': f1_score(y_test, y_pred, pos_label='DDoS', average='binary'),
                'training_time': training_time
            }
            results[name] = metrics

            print(f"   ✅ {name} — F1: {metrics['f1']:.4f}, Time: {training_time:.2f}s")

        except Exception as e:
            training_time = time.time() - start_time  # <-- Даже если ошибка
            print(f"   ❌ {name} — Ошибка: {e}, Time: {training_time:.2f}s")
            # В случае ошибки — NaN для метрик, но время есть
            results[name] = {m: float('nan') for m in ['accuracy', 'precision', 'recall', 'f1']}
            results[name]['training_time'] = training_time

    # Сводная таблица
    results_df = pd.DataFrame(results).T
    print("\n📋 Сравнение моделей:")
    # Округляем только числовые столбцы
    numeric_cols = results_df.select_dtypes(include=[np.number]).columns
    # Округляем до 4 знаков, кроме 'training_time' — до 2
    for col in numeric_cols:
        if col == 'training_time':
            results_df[col] = results_df[col].round(2)
        else:
            results_df[col] = results_df[col].round(4)
    print(results_df)

    # Определяем лучшую модель по F1
    valid_results = results_df.dropna(how='all')
    if valid_results.empty:
        print("❌ Ни одна модель не обучилась успешно.")
        # Возвращаем DataFrame с NaN, чтобы не падало в app.py
        return results_df

    best_model_name = valid_results['f1'].idxmax()
    best_model = models[best_model_name]

    print(f"\n🏆 Лучшая модель: **{best_model_name}** (F1 = {valid_results.loc[best_model_name, 'f1']:.4f})")

    # Подробный отчёт для лучшей модели (если она не XGBoost)
    if best_model_name != 'XGBoost':
        y_pred_best = best_model.predict(X_test)
        print("\n📊 Подробный отчёт на тестовой выборке:")
        print(classification_report(y_test, y_pred_best, digits=4))

    # === Сохранение ===
    try:
        joblib.dump(best_model, MODEL_PATH)
        print(f"💾 Модель сохранена: {MODEL_PATH}")
    except Exception as e:
        print(f"⚠️ Ошибка сохранения модели: {e}")

    try:
        joblib.dump(feature_names, FEATURE_NAMES_PATH)
        print(f"💾 Имена признаков сохранены: {FEATURE_NAMES_PATH}")
    except Exception as e:
        print(f"⚠️ Ошибка сохранения feature_names.pkl: {e}")

    return results_df


if __name__ == "__main__":
    print("🚀 Запуск обучения моделей (с субдискретизацией)...")
    results = train_and_compare_models()
    print("\n✅ Обучение завершено.")