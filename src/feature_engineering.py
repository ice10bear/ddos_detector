# feature_engineering.py

# src/feature_engineering.py

import pandas as pd
from scapy.all import rdpcap, IP, TCP, UDP

def extract_features_from_dataframe(df):
    """
    Добавляет вычисляемые признаки к DataFrame.
    Например: отношение SYN/ACK, энтропия размеров пакетов и т.д.
    """
    # Пример: если есть колонки Fwd Packet Length Max/Min/Mean/Std
    if 'Fwd Packet Length Mean' in df.columns and 'Fwd Packet Length Std' in df.columns:
        df['Fwd_Packet_Length_CV'] = df['Fwd Packet Length Std'] / df['Fwd Packet Length Mean']  # Коэффициент вариации
    # Можно добавить другие признаки по необходимости
    return df

def extract_features_from_pcap(pcap_path):
    """
    Выполняет полный анализ PCAP-файла и возвращает DataFrame с расширенными признаками.
    """
    packets = rdpcap(pcap_path)
    features_list = []

    for packet in packets:
        if IP not in packet:
            continue

        ip_layer = packet[IP]
        if TCP in ip_layer:
            transport_layer = packet[TCP]
        elif UDP in ip_layer:
            transport_layer = packet[UDP]
        else:
            continue

        # Извлекаем базовые метаданные
        dst_port = transport_layer.dport
        src_port = transport_layer.sport
        flags = transport_layer.flags if TCP in ip_layer else 0
        ttl = ip_layer.ttl

        # Здесь можно вычислить IAT, энтропию и т.д. (если нужно)
        # Для простоты пока просто собираем статистику
        features_list.append({
            'Destination Port': dst_port,
            'Source Port': src_port,
            'TTL': ttl,
            'TCP Flags': int(flags) if TCP in ip_layer else 0,
            'Protocol': 'TCP' if TCP in ip_layer else 'UDP',
            'Label': 'UNKNOWN'
        })

    return pd.DataFrame(features_list)

# Если нужно объединить обработку CSV и PCAP
def process_data(filepath):
    """
    Унифицированная функция: принимает CSV или PCAP, возвращает DataFrame с признаками.
    """
    ext = filepath.lower().split('.')[-1]
    if ext == 'csv':
        df = pd.read_csv(filepath)
        # Нормализуем имена колонок (можно вызвать normalize_column_names из data_loader.py)
        # Добавляем вычисляемые признаки
        df = extract_features_from_dataframe(df)
    elif ext == 'pcap':
        df = extract_features_from_pcap(filepath)
    else:
        raise ValueError(f"Неподдерживаемый формат: {ext}")

    return df