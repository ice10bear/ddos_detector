# src/data_loader.py
import pandas as pd
import numpy as np 
import os
from src.pcap_analyzer import read_pcap

def normalize_column_names(df):
    """
    Нормализует названия колонок в DataFrame, переименовывая их в стандартные.
    Поддерживает NetFlow/sFlow имена, а также пробелы и разный регистр.
    """
    rename_map = {
        # Порт назначения
        'Dst Port': 'Destination Port',
        'dst_port': 'Destination Port',
        'Destination Port': 'Destination Port',
        'Destination_Port': 'Destination Port',
        'dst_port_num': 'Destination Port',
        'dPort': 'Destination Port',
        'Destination port': 'Destination Port',
        'Dst_Port': 'Destination Port',
        ' Destination Port': 'Destination Port',
        'Destination Port ': 'Destination Port',
        # <-- Добавлены возможные имена -->
        'Tot Dst Port': 'Destination Port',
        'DstPort': 'Destination Port',
        'Dest Port': 'Destination Port',
        'DestinationPort': 'Destination Port',

        # Протокол
        'Protocol': 'Protocol',
        'proto': 'Protocol',
        'L4 Protocol': 'Protocol',
        'ProtocolName': 'Protocol',

        # Пакеты и байты (forward/backward)
        'Fwd Pkts': 'Total Fwd Packets',
        'Total Fwd Packets': 'Total Fwd Packets',
        'fwd_pkts': 'Total Fwd Packets',
        'Total Forward Packets': 'Total Fwd Packets',
        'Total Fwd Packet': 'Total Fwd Packets',
        # <-- Добавлены возможные имена -->
        'Tot Fwd Pkts': 'Total Fwd Packets',      # <-- ЧАСТОЕ ИМЯ
        'Total Fwd Pkts': 'Total Fwd Packets',
        'FwdPkts': 'Total Fwd Packets',
        'TotalFwdPackets': 'Total Fwd Packets',
        'Total Forward Pkts': 'Total Fwd Packets',

        'Total Backward Packets': 'Total Backward Packets',
        'Bwd Pkts': 'Total Backward Packets',
        'bwd_pkts': 'Total Backward Packets',
        # <-- Добавлены возможные имена -->
        'Tot Bwd Pkts': 'Total Backward Packets', # <-- ЧАСТОЕ ИМЯ
        'Total Bwd Pkts': 'Total Backward Packets',
        'BwdPkts': 'Total Backward Packets',
        'TotalBwdPackets': 'Total Backward Packets',
        'Total Backward Pkts': 'Total Backward Packets',

        # Общая длина пакетов (forward/backward)
        'TotLen Fwd Pkts': 'Total Length of Fwd Packets',
        'Total Length of Fwd Packets': 'Total Length of Fwd Packets',
        'Total Length Fwd Pkts': 'Total Length of Fwd Packets',
        'Fwd Pkts Tot Len': 'Total Length of Fwd Packets',
        # backward
        'TotLen Bwd Pkts': 'Total Length of Bwd Packets',
        'Total Length of Bwd Packets': 'Total Length of Bwd Packets',
        'Total Length Bwd Pkts': 'Total Length of Bwd Packets',
        'Bwd Pkts Tot Len': 'Total Length of Bwd Packets',

        # Продолжительность потока
        'Flow Duration': 'Flow Duration',
        'flow_duration': 'Flow Duration',
        'duration': 'Flow Duration',
        'Duration': 'Flow Duration',
        'FlowDuration': 'Flow Duration',

        # Метка
        'Label': 'Label',
        'label': 'Label',
        'Class': 'Label',
        'class': 'Label',
        'Attack': 'Label',
        'Attack_Type': 'Label',
        'attack': 'Label',
        ' B Label': 'Label',
        'Label ': 'Label',
        ' Label': 'Label',  # <-- Добавлено: ' Label' -> 'Label'
        'Type': 'Label',    # <-- Иногда используется 'Type' вместо 'Label'
        'Category': 'Label', # <-- Иногда используется 'Category'

        # Доп. NetFlow признаки (чтобы не терять их!)
        'Src IP' : 'Src IP',
        'src_ip': 'Src IP',
        'Source IP': 'Src IP',
        'Src IP': 'Src IP',
        'Dst IP': 'Dst IP',
        'dst_ip': 'Dst IP',
        'Destination IP': 'Dst IP',
        'Dst IP': 'Dst IP',

        'Fwd Packet Length Max': 'Fwd Packet Length Max',
        'Fwd Pkt Len Max': 'Fwd Packet Length Max',       # <-- ЧАСТОЕ ИМЯ
        'Fwd Packet Len Max': 'Fwd Packet Length Max',
        'FwdPktLenMax': 'Fwd Packet Length Max',

        'Fwd Packet Length Min': 'Fwd Packet Length Min',
        'Fwd Pkt Len Min': 'Fwd Packet Length Min',       # <-- ЧАСТОЕ ИМЯ
        'Fwd Packet Len Min': 'Fwd Packet Length Min',
        'FwdPktLenMin': 'Fwd Packet Length Min',

        'Fwd Packet Length Mean': 'Fwd Packet Length Mean',
        'Fwd Pkt Len Mean': 'Fwd Packet Length Mean',     # <-- ЧАСТОЕ ИМЯ
        'Fwd Packet Len Mean': 'Fwd Packet Length Mean',
        'FwdPktLenMean': 'Fwd Packet Length Mean',

        'Fwd Packet Length Std': 'Fwd Packet Length Std',
        'Fwd Pkt Len Std': 'Fwd Packet Length Std',       # <-- ЧАСТОЕ ИМЯ
        'Fwd Packet Len Std': 'Fwd Packet Length Std',
        'FwdPktLenStd': 'Fwd Packet Length Std',

        'Bwd Packet Length Max': 'Bwd Packet Length Max',
        'Bwd Pkt Len Max': 'Bwd Packet Length Max',       # <-- ЧАСТОЕ ИМЯ
        'Bwd Packet Len Max': 'Bwd Packet Length Max',
        'BwdPktLenMax': 'Bwd Packet Length Max',

        'Bwd Packet Length Min': 'Bwd Packet Length Min',
        'Bwd Pkt Len Min': 'Bwd Packet Length Min',       # <-- ЧАСТОЕ ИМЯ
        'Bwd Packet Len Min': 'Bwd Packet Length Min',
        'BwdPktLenMin': 'Bwd Packet Length Min',

        'Bwd Packet Length Mean': 'Bwd Packet Length Mean',
        'Bwd Pkt Len Mean': 'Bwd Packet Length Mean',     # <-- ЧАСТОЕ ИМЯ
        'Bwd Packet Len Mean': 'Bwd Packet Length Mean',
        'BwdPktLenMean': 'Bwd Packet Length Mean',

        'Bwd Packet Length Std': 'Bwd Packet Length Std',
        'Bwd Pkt Len Std': 'Bwd Packet Length Std',       # <-- ЧАСТОЕ ИМЯ
        'Bwd Packet Len Std': 'Bwd Packet Length Std',
        'BwdPktLenStd': 'Bwd Packet Length Std',

        'Flow Bytes/s': 'Flow Bytes/s',
        'Flow Byts/s': 'Flow Bytes/s',
        'FlowBytesPerSec': 'Flow Bytes/s',

        'Flow Packets/s': 'Flow Packets/s',
        'Flow Pkts/s': 'Flow Packets/s',
        'FlowPktsPerSec': 'Flow Packets/s',

        'Flow IAT Mean': 'Flow IAT Mean',
        'Flow IAT Mean': 'Flow IAT Mean',
        'FlowIATMean': 'Flow IAT Mean',

        'Fwd IAT Total': 'Fwd IAT Total',
        'Fwd IAT Tot': 'Fwd IAT Total',
        'FwdIATTot': 'Fwd IAT Total',

        'Bwd IAT Total': 'Bwd IAT Total',
        'Bwd IAT Tot': 'Bwd IAT Total',
        'BwdIATTot': 'Bwd IAT Total',

        'Active Mean': 'Active Mean',
        'Active Mean': 'Active Mean',
        'ActiveMean': 'Active Mean',

        'Idle Mean': 'Idle Mean',
        'Idle Mean': 'Idle Mean',
        'IdleMean': 'Idle Mean',
    
    }

    existing_columns = set(df.columns)
    rename_dict = {col: rename_map[col] for col in existing_columns if col in rename_map}
    if rename_dict:
        df.rename(columns=rename_dict, inplace=True)
        print(f"✅ Переименованы колонки: {rename_dict}")
    else:
        print("ℹ️ Не найдено колонок для нормализации (или уже правильные имена).")
    return df


def validate_dataset(df, strict_mode=True):
    """
    Проверяет, что в DataFrame есть 'Label' и, если strict_mode=True,
    также 'Destination Port' и 'Total Fwd Packets'.
    """
    if 'Label' not in df.columns:
        raise ValueError("❌ Отсутствует колонка 'Label' даже после нормализации.")

    if strict_mode:
        required_columns = ['Destination Port', 'Total Fwd Packets', 'Label']
        missing_cols = [col for col in required_columns if col not in df.columns]
        if missing_cols:
            raise ValueError(f"❌ Отсутствуют необходимые колонки: {missing_cols}")
        print("✅ Данные прошли строгую валидацию")
    else:
        print("✅ Данные прошли базовую валидацию (только Label)")

    return True


def prepare_dataset(df, use_all_features=False):
    """
    Подготавливает DataFrame для обучения/анализа.
    use_all_features: если True — возвращает все числовые признаки + 'Label'.
                     если False — только ['Destination Port', 'Total Fwd Packets', 'Label'].
    """
    if 'Label' not in df.columns:
        raise ValueError("❌ Колонка 'Label' отсутствует.")

    df = df.copy()
    # Приведение меток
    df['Label'] = df['Label'].astype(str).str.strip()
    df['Label'] = df['Label'].apply(lambda x: 'NORMAL' if x.upper() == 'BENIGN' else 'DDoS')

    # --- ПОДГОТОВКА КОЛОНКИ 'Destination Port' и 'Total Fwd Packets' ---
    # Если они существуют, но не числовые — привести к числу
    for col in ['Destination Port', 'Total Fwd Packets']:
        if col in df.columns:
            original_dtype = df[col].dtype
            if not pd.api.types.is_numeric_dtype(original_dtype):
                print(f"⚠️ Колонка '{col}' не числовая ({original_dtype}). Пытаемся преобразовать...")
                df[col] = pd.to_numeric(df[col], errors='coerce')
                if df[col].isna().all():
                    print(f"❌ Колонка '{col}' не содержит числовых данных после преобразования.")
                else:
                    print(f"✅ Колонка '{col}' преобразована в числовой формат.")

    if use_all_features:
        # Оставляем все числовые колонки, кроме Label
        numeric_cols = df.select_dtypes(include=['int', 'float']).columns.tolist()
        if 'Label' in numeric_cols:
            numeric_cols.remove('Label')
        final_cols = numeric_cols + ['Label']
        missing = set(final_cols) - set(df.columns)
        if missing:
            raise ValueError(f"❌ Отсутствуют числовые колонки: {missing}")
        df = df[final_cols]
    else:
        # Старая упрощённая логика — для совместимости
        required_cols = ['Destination Port', 'Total Fwd Packets', 'Label']
        missing = [col for col in required_cols if col not in df.columns]
        if missing:
            raise ValueError(f"❌ Отсутствуют: {missing}")
        df = df[required_cols]

    # ЗАМЕНЯЕМ infinity на NaN
    df = df.replace([np.inf, -np.inf], np.nan)

    # Убираем строки с NaN
    df.dropna(inplace=True)

    # Проверяем итоговые метки
    unique_labels = df['Label'].unique()
    for lbl in unique_labels:
        if lbl not in ['NORMAL', 'DDoS']:
            print(f"⚠️ Неизвестная метка '{lbl}' → конвертируем в 'DDoS'")
            df.loc[df['Label'] == lbl, 'Label'] = 'DDoS'

    print(f"✅ Подготовлено {len(df)} строк. Признаков: {len(df.columns)-1}")
    return df


def load_dataset(filepath, use_all_features=False):
    """
    Загружает CSV/PCAP → нормализует → валидирует → подготавливает.
    use_all_features: если True — использует все числовые признаки.
                      если False — только ['Destination Port', 'Total Fwd Packets', 'Label'].
    """
    try:
        ext = os.path.splitext(filepath)[1].lower()
        if ext == '.csv':
            df = pd.read_csv(filepath)
            if 'Unnamed: 0' in df.columns:
                df.drop(columns=['Unnamed: 0'], inplace=True)
        elif ext == '.pcap':
            df = read_pcap(filepath)
            if df is None:
                raise ValueError("Ошибка чтения PCAP")
        else:
            raise ValueError(f"❌ Неподдерживаемый формат: {ext}")

        if df is None or df.empty:
            raise ValueError("❌ Файл пуст")

        print(f"📋 Загружен файл: {os.path.basename(filepath)}")
        print(f"   Колонки: {list(df.columns)}")

        df = normalize_column_names(df)
        validate_dataset(df, strict_mode=not use_all_features)  # Валидация зависит от режима
        df = prepare_dataset(df, use_all_features=use_all_features)

        print("✅ Данные успешно загружены, валидированы и подготовлены")
        return df

    except ValueError as ve:
        print(f"❌ Ошибка валидации: {ve}")
        return None
    except Exception as e:
        print(f"❌ Ошибка загрузки данных: {e}")
        return None


def load_full_features_dataset(filepath):
    """
    Удобная функция для загрузки датасета с **всеми числовыми признаками**.
    Использует `load_dataset(filepath, use_all_features=True)`.
    """
    print("🔄 Загрузка датасета с полным набором признаков...")
    return load_dataset(filepath, use_all_features=True)
