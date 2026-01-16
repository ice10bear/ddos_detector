# train_stream_model.py
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
import joblib
import os

# --- Настройки ---
DATA_PATH = "data/DrDoS_DNS.csv"
MODEL_PATH = "models/stream_model.pkl"
FEATURE_NAMES_PATH = "models/stream_feature_names.pkl"

# --- Создание директории ---
os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)

# --- Загрузка данных ---
df = pd.read_csv(DATA_PATH, low_memory=False)

print("Доступные колонки в датасете:")
print(list(df.columns))

# --- Поиск колонки с меткой ---
possible_label_names = [
    'Label', 'label', 'Class', 'class', 'Attack', 'attack', 'B_Label', 'Label ', ' Label', 'Type'
]

label_col = None
for col in possible_label_names:
    if col in df.columns:
        label_col = col
        break

if label_col is None:
    print("❌ Не найдена колонка с меткой (Label, Attack, Class и т.д.)")
    exit()

print(f"✅ Найдена колонка с меткой: '{label_col}'")

# --- Выбираем только пакетные признаки ---
packet_features = [
    'Source Port',
    'Destination Port',
    'Protocol',
    'Fwd Packet Length Max',
    'Fwd Packet Length Min',
    'Fwd Packet Length Mean',
    'Fwd Packet Length Std',
    'Bwd Packet Length Max',
    'Bwd Packet Length Min',
    'Bwd Packet Length Mean',
    'Bwd Packet Length Std',
    'Flow Duration',
    'Header Length',
    'Fwd Header Length',
    'Bwd Header Length',
    'Min Packet Length',
    'Max Packet Length',
    'Packet Length Mean',
    'Packet Length Std',
    'Packet Length Variance',
    'FIN Flag Count',
    'SYN Flag Count',
    'RST Flag Count',
    'PSH Flag Count',
    'ACK Flag Count',
    'URG Flag Count',
    'CWE Flag Count',
    'ECE Flag Count',
    'Down/Up Ratio',
    'Average Packet Size',
    'Avg Fwd Segment Size',
    'Avg Bwd Segment Size',
    'Fwd Avg Bytes/Bulk',
    'Fwd Avg Packets/Bulk',
    'Fwd Avg Bulk Rate',
    'Bwd Avg Bytes/Bulk',
    'Bwd Avg Packets/Bulk',
    'Bwd Avg Bulk Rate',
    'Subflow Fwd Packets',
    'Subflow Bwd Packets',
    'Subflow Fwd Bytes',
    'Subflow Bwd Bytes',
    'Init_Win_bytes_forward',
    'Init_Win_bytes_backward',
    'act_data_pkt_fwd',
    'min_seg_size_forward',
    'Active Mean',
    'Active Std',
    'Active Max',
    'Active Min',
    'Idle Mean',
    'Idle Std',
    'Idle Max',
    'Idle Min',
    'Flow Bytes/s',
    'Flow Packets/s',
    'Flow IAT Mean',
    'Flow IAT Std',
    'Flow IAT Max',
    'Flow IAT Min',
    'Fwd IAT Total',
    'Fwd IAT Mean',
    'Fwd IAT Std',
    'Fwd IAT Max',
    'Fwd IAT Min',
    'Bwd IAT Total',
    'Bwd IAT Mean',
    'Bwd IAT Std',
    'Bwd IAT Max',
    'Bwd IAT Min',
    'Fwd PSH Flags',
    'Bwd PSH Flags',
    'Fwd URG Flags',
    'Bwd URG Flags',
    'Total Length of Fwd Packets',
    'Total Length of Bwd Packets',
    'Total Fwd Packets',
    'Total Backward Packets',
    'TCP Window Scale',
    'TotLen Fwd Pkts',
    'TotLen Bwd Pkts',
    'Source IP',
    'Destination IP',
]

# Фильтруем только те, что есть в датасете
available_features = [f for f in packet_features if f in df.columns]

print(f"✅ Используемые признаки: {len(available_features)} шт.")
print(available_features)

if len(available_features) == 0:
    print("❌ Ни один из указанных признаков не найден в датасете.")
    exit()

X = df[available_features]
y = df[label_col]

# Приводим метки к двум классам: NORMAL / DDoS
y = y.apply(lambda x: 'DDoS' if str(x).upper() != 'BENIGN' else 'NORMAL')

# --- ЗАМЕНЯЕМ inf на NaN ---
X = X.replace([np.inf, -np.inf], np.nan)

# Удаляем строки с NaN
df_clean = pd.concat([X, y], axis=1).dropna()
X = df_clean[available_features]
y = df_clean[label_col]

if len(X) == 0:
    print("❌ После очистки данных не осталось строк для обучения.")
    exit()

print(f"✅ Размер очищенного датасета: {len(X)} строк")

# Разделение данных
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

# Обучение модели
model = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
model.fit(X_train, y_train)

# Оценка
y_pred = model.predict(X_test)
print("\n✅ Classification Report:")
print(classification_report(y_test, y_pred))

# Сохранение модели
joblib.dump(model, MODEL_PATH)
joblib.dump(list(X.columns), FEATURE_NAMES_PATH)

print(f"\n✅ Модель сохранена: {MODEL_PATH}")
print(f"✅ Имена признаков сохранены: {FEATURE_NAMES_PATH}")