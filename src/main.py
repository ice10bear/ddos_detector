# src/main.py
import logging
import os
import joblib
import pandas as pd
import sys

# --- Добавляем папку src в sys.path ---
# Это позволяет импортировать модули из src как обычные пакеты
# когда скрипт запускается из корня проекта
current_dir = os.path.dirname(__file__)  # Папка src
project_root = os.path.join(current_dir, "..")  # Корень проекта
sys.path.append(project_root)  # Добавляем корень в путь поиска модулей

# Импорты из твоих модулей
from src.data_loader import load_dataset  # Обновлённый data_loader
from src.detector import detect_ddos_simple
from src.visualization import plot_packet_distribution

# --- Настройка логгирования ---
LOGS_DIR = os.path.join(project_root, "logs")
LOG_FILE = os.path.join(LOGS_DIR, "ddos_alerts.log")

os.makedirs(LOGS_DIR, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE, encoding='utf-8'),
        logging.StreamHandler()  # Вывод в консоль тоже оставим
    ]
)

def load_model_and_features(model_path, features_path):
    """
    Загружает модель и список ожидаемых признаков.
    """
    try:
        model = joblib.load(model_path)
        logging.info(f"✅ Модель загружена: {type(model).__name__}")
    except FileNotFoundError:
        logging.error(f"❌ Модель не найдена: {model_path}")
        return None, None
    except Exception as e:
        logging.error(f"❌ Ошибка загрузки модели: {e}")
        return None, None

    # Загружаем имена признаков
    expected_features = None
    if os.path.exists(features_path):
        try:
            expected_features = joblib.load(features_path)
            logging.info(f"✅ Загружены имена признаков ({len(expected_features)} шт.): {expected_features[:5]}...")
        except Exception as e:
            logging.error(f"❌ Не удалось загрузить feature_names.pkl: {e}")
    else:
        logging.error(f"❌ Файл feature_names.pkl не найден: {features_path}")
        # Попытка извлечь из модели (если обучалась на DataFrame)
        if hasattr(model, 'feature_names_in_'):
            expected_features = list(model.feature_names_in_)
            logging.info(f"✅ Извлечены имена признаков из модели: {expected_features[:5]}...")
        else:
            logging.error("❌ Не удалось извлечь имена признаков из модели.")

    return model, expected_features


if __name__ == "__main__":
    dataset_path = os.path.join(project_root, "data", "DrDoS_UDP.csv")  # Пример NetFlow датасета
    model_path = os.path.join(project_root, "models", "best_model.pkl")  # Убедитесь, что имя совпадает с trainer.py
    features_path = os.path.join(project_root, "models", "feature_names.pkl")

    # --- Загрузка модели и признаков ---
    model, expected_features = load_model_and_features(model_path, features_path)

    if model is None or expected_features is None:
        logging.error("❌ Не удалось загрузить модель или признаки. Выход.")
        exit()

    # --- Загрузка датасета ---
    try:
        df = load_dataset(dataset_path, use_all_features=True)  # Обновлённый data_loader
        if df is None or df.empty:
            raise ValueError("❌ Загруженный датасет пуст или не прошёл валидацию.")
    except Exception as e:
        logging.error(f"❌ Ошибка при загрузке датасета: {e}")
        exit()

    logging.info(f"✅ Датасет загружен: {len(df)} строк, {len(df.columns)-1} признаков.")

    # --- Подготовка признаков ---
    # Теперь мы знаем, какие признаки ожидаются
    missing_cols = [col for col in expected_features if col not in df.columns]
    if missing_cols:
        logging.error(f"❌ Отсутствуют ожидаемые признаки: {missing_cols}")
        exit()

    # Формируем признаки
    features = df[expected_features]

    # --- Предсказание модели ---
    try:
        predictions = model.predict(features)
        df['Prediction'] = predictions
        logging.info("✅ Предсказания модели выполнены успешно.")
    except Exception as e:
        logging.error(f"❌ Ошибка при выполнении предсказания: {e}")
        exit()

    print("\n🔍 Результаты предсказания модели:")
    # Показываем только первые 10 строк, чтобы не перегружать вывод
    print(df[['Label', 'Prediction']].head(10))

    # --- Поиск подозрительного трафика ---
    try:
        suspicious_traffic = df[df['Prediction'] == 'DDoS']
    except KeyError:
        logging.error("❌ Колонка 'Prediction' не найдена. Возможно, модель не вернула ожидаемые значения.")
        exit()

    # --- Логирование подозрений (с ограничением) ---
    logging.info(f"\n🔍 Найдено {len(suspicious_traffic)} подозрительных записей:")
    if not suspicious_traffic.empty:
        print(suspicious_traffic[['Label', 'Prediction']].head(10)) # Показываем только метки и предсказания

        # Логируем только первые N подозрительных записей, чтобы не переполнять диск
        max_logs = 100  # Напимер, логировать только первые 100 подозрений
        for index, row in suspicious_traffic.head(max_logs).iterrows():
            # Логируем только важные поля, чтобы не перегружать лог
            logging.warning(f"Подозрительная активность обнаружена! "
                            f"Label: {row['Label']}, "
                            f"Prediction: {row['Prediction']}")

        if len(suspicious_traffic) > max_logs:
            logging.warning(f"⚠️ Логирование ограничено первыми {max_logs} записями из {len(suspicious_traffic)}.")

        print(f"\n✅ Подозрительные записи (ограничено {max_logs}) залогированы в {LOG_FILE}")
    else:
        print("✅ Подозрительных записей не найдено.")

    # --- Визуализация ---
    try:
        # Визуализация может потребовать конкретные колонки.
        # plot_packet_distribution ожидает 'Total Fwd Packets'. Проверим её наличие.
        if ' Total Fwd Packets' in df.columns:  # Обратите внимание на пробел в начале
            plot_packet_distribution(df)
        else:
            print("⚠️ Колонка 'Total Fwd Packets' отсутствует. Пропускаем plot_packet_distribution.")
    except Exception as e:
        print(f"❌ Ошибка при построении графика: {e}")

    print("\n✅ main.py завершён.")