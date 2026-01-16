"""
FastAPI-сервер для интеллектуального обнаружения DDoS-атак.
Поддерживает:
- Предсказание по одному экземпляру
- Batch-предсказание (список записей)
- Валидацию набора признаков по обученной модели
- Совместимость с моделями, обученными в trainer.py (все числовые признаки, кроме 'Label')
"""

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field, ValidationError
from typing import List, Dict, Any, Optional
import joblib
import numpy as np
import pandas as pd
import os
import sys
import logging

# --- Настройка логгирования ---
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("ddos-api")

# --- Добавляем src в sys.path ---
sys.path.append(os.path.join(os.path.dirname(__file__), "src"))

# --- Пути ---
PROJECT_ROOT = os.path.dirname(__file__)
MODEL_PATH = os.path.join(PROJECT_ROOT, "models", "best_model.pkl")
FEATURES_PATH = os.path.join(PROJECT_ROOT, "models", "feature_names.pkl")  # ← будет создан trainer.py

# --- Глобальные переменные ---
model = None
expected_features = None

# --- Загрузка модели и признаков ---
def load_model_and_features():
    global model, expected_features
    try:
        model = joblib.load(MODEL_PATH)
        logger.info(f"✅ Модель загружена: {type(model).__name__}")
    except Exception as e:
        logger.error(f"❌ Ошибка загрузки модели: {e}")
        raise RuntimeError(f"Не удалось загрузить модель: {e}")

    # Загружаем имена признаков
    if os.path.exists(FEATURES_PATH):
        try:
            expected_features = joblib.load(FEATURES_PATH)
            logger.info(f"✅ Загружены имена признаков ({len(expected_features)} шт.): {expected_features[:5]}...")
        except Exception as e:
            logger.error(f"❌ Не удалось загрузить feature_names.pkl: {e}")
            expected_features = None
    else:
        logger.warning(f"⚠️ Файл feature_names.pkl не найден: {FEATURES_PATH}")

    # Если не удалось загрузить из файла, пробуем извлечь из модели
    if expected_features is None and hasattr(model, 'feature_names_in_'):
        expected_features = list(model.feature_names_in_)
        logger.info(f"✅ Извлечены имена признаков из модели: {expected_features[:5]}...")

    if expected_features is None:
        raise RuntimeError(
            "Не удалось определить список ожидаемых признаков. "
            "Убедитесь, что trainer.py сохранил feature_names.pkl."
        )

# Загружаем при старте
try:
    load_model_and_features()
except Exception as e:
    logger.critical(f"❌ КРИТИЧЕСКАЯ ОШИБКА: {e}")
    model = None
    expected_features = None

# --- Pydantic модели ---
class PredictionRequest(BaseModel):
    features: Dict[str, float] = Field(
        ...,
        description="Словарь {имя_признака: значение}. Все признаки, кроме 'Label', должны присутствовать.",
        example={
            "Destination Port": 80.0,
            "Total Fwd Packets": 1500.0,
            "Flow Duration": 120000.0,
            "Fwd Packet Length Max": 1400.0,
            # ... остальные признаки (их ~80-100 из датасета)
        }
    )

class BatchPredictionRequest(BaseModel):
    samples: List[Dict[str, float]] = Field(
        ...,
        description="Список записей, каждая — словарь признаков.",
        min_items=1,
        max_items=1000
    )

class PredictionResponse(BaseModel):
    prediction: str  # 'NORMAL' или 'DDoS'
    confidence: Optional[float] = None  # если модель поддерживает predict_proba

class BatchPredictionResponse(BaseModel):
    predictions: List[PredictionResponse]

# --- Валидация входных данных ---
def validate_features(input_dict: Dict[str, Any]) -> pd.DataFrame:
    """
    Проверяет, что все expected_features присутствуют и числовые.
    Возвращает DataFrame размера (1, n_features) в правильном порядке.
    """
    missing = set(expected_features) - set(input_dict.keys())
    extra = set(input_dict.keys()) - set(expected_features)
    if missing:
        raise ValueError(f"❌ Отсутствуют обязательные признаки: {sorted(missing)}")
    if extra:
        logger.warning(f"⚠️ Обнаружены лишние признаки (проигнорированы): {sorted(extra)}")

    # Приведение к float и упорядочивание
    try:
        ordered_values = [float(input_dict[f]) for f in expected_features]
    except (ValueError, TypeError) as e:
        raise ValueError(f"❌ Некорректное значение признака: {e}")

    return pd.DataFrame([ordered_values], columns=expected_features)

# --- Инициализация FastAPI ---
app = FastAPI(
    title="🛡️ DDoS Detector API",
    description=(
        "REST API для системы обнаружения DDoS-атак. Поддерживает batch-обработку. "
        "Основана на Random Forest (лучшая модель по F1-score)."
    ),
    version="1.1.0",
    contact={"name": "Maxa", "email": "maxa@example.com"},
)

# --- Эндпоинт: проверка работоспособности ---
@app.get("/health", summary="Проверка состояния")
async def health_check():
    status = "healthy" if model is not None and expected_features else "unhealthy"
    return {
        "status": status,
        "model_loaded": model is not None,
        "feature_count": len(expected_features) if expected_features else 0,
        "features_sample": expected_features[:3] if expected_features else []
    }

# --- Эндпоинт: получить список признаков ---
@app.get("/features", summary="Получить список ожидаемых признаков")
async def get_features():
    if expected_features is None:
        raise HTTPException(status_code=500, detail="❌ Признаки не загружены.")
    return {"feature_count": len(expected_features), "features": expected_features}

# --- Эндпоинт: предсказание для одного экземпляра ---
@app.post("/predict", response_model=PredictionResponse, summary="Предсказать для одной записи")
async def predict(request: PredictionRequest):
    if model is None or expected_features is None:
        raise HTTPException(status_code=500, detail="❌ Модель не загружена.")

    try:
        X = validate_features(request.features)
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=f"❌ Ошибка валидации: {ve}")

    try:
        pred = model.predict(X)[0]
        conf = None
        if hasattr(model, "predict_proba"):
            proba = model.predict_proba(X)[0]
            # Определяем индекс класса 'DDoS' (обычно 1, но может отличаться)
            try:
                ddos_idx = list(model.classes_).index("DDoS")
                conf = float(proba[ddos_idx])
            except ValueError:
                # Если 'DDoS' нет, берем максимум
                conf = float(max(proba))
        return PredictionResponse(prediction=pred, confidence=conf)
    except Exception as e:
        logger.error(f"❌ Ошибка предсказания: {e}")
        raise HTTPException(status_code=500, detail=f"❌ Ошибка при предсказании: {e}")

# --- Эндпоинт: batch-предсказание ---
@app.post("/predict-batch", response_model=BatchPredictionResponse, summary="Предсказать для списка записей")
async def predict_batch(request: BatchPredictionRequest):
    if model is None or expected_features is None:
        raise HTTPException(status_code=500, detail="❌ Модель не загружена.")

    try:
        # Валидация всех записей
        dfs = []
        for i, sample in enumerate(request.samples):
            try:
                df = validate_features(sample)
                dfs.append(df)
            except ValueError as ve:
                raise HTTPException(
                    status_code=400,
                    detail=f"❌ Ошибка в записи #{i+1}: {ve}"
                )
        X_batch = pd.concat(dfs, ignore_index=True)
    except ValidationError as ve:
        raise HTTPException(status_code=422, detail=str(ve))

    try:
        preds = model.predict(X_batch)
        confidences = None
        if hasattr(model, "predict_proba"):
            probas = model.predict_proba(X_batch)
            try:
                ddos_idx = list(model.classes_).index("DDoS")
                confidences = [float(p[ddos_idx]) for p in probas]
            except ValueError:
                confidences = [float(max(p)) for p in probas]

        results = []
        for i, pred in enumerate(preds):
            res = {"prediction": pred}
            if confidences is not None:
                res["confidence"] = confidences[i]
            results.append(PredictionResponse(**res))

        return BatchPredictionResponse(predictions=results)
    except Exception as e:
        logger.error(f"❌ Ошибка batch-предсказания: {e}")
        raise HTTPException(status_code=500, detail=f"❌ Ошибка при batch-предсказании: {e}")

# --- Запуск сервера ---
if __name__ == "__main__":
    import uvicorn
    uvicorn.run("api:app", host="127.0.0.1", port=8000, reload=True)