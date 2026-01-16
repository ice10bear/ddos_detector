# src/pcap_analyzer.py
import pandas as pd
from scapy.all import rdpcap, IP, UDP, TCP

def stream_pcap_packets(filepath, batch_size=100):
    """
    Генератор, возвращает пакеты из pcap-файла пачками.
    """
    packets = rdpcap(filepath)
    total = len(packets)
    for i in range(0, total, batch_size):
        yield packets[i:i + batch_size]


def extract_features_from_batch(packet_batch):
    """
    Извлекает признаки из пачки пакетов.
    Возвращает DataFrame с признаками.
    """
    features_list = []

    for pkt in packet_batch:
        if IP in pkt:
            ip_layer = pkt[IP]
            protocol = ip_layer.proto
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            length = ip_layer.len
            ttl = ip_layer.ttl
        else:
            continue  # Пропустить, если не IP

        if TCP in pkt:
            sport = pkt[TCP].sport
            dport = pkt[TCP].dport
            header_len = pkt[TCP].dataofs * 4 if pkt[TCP].dataofs else 0
        elif UDP in pkt:
            sport = pkt[UDP].sport
            dport = pkt[UDP].dport
            header_len = 8
        else:
            sport = dport = header_len = 0

        features = {
            'Source IP': src_ip,
            'Destination IP': dst_ip,
            'Source Port': sport,
            'Destination Port': dport,
            'Protocol': protocol,
            'Total Length of Fwd Packets': length,
            'Header Length': header_len,
            'TTL': ttl,
            # Добавьте другие признаки по необходимости
        }
        features_list.append(features)

    df = pd.DataFrame(features_list)
    return df


def read_pcap_as_stream(filepath, batch_size=100):
    """
    Возвращает генератор, который выдает DataFrame'ы с признаками из pcap-файла.
    """
    for packet_batch in stream_pcap_packets(filepath, batch_size):
        df_batch = extract_features_from_batch(packet_batch)
        if not df_batch.empty:
            yield df_batch


def read_pcap(filepath):
    """
    Читает .pcap файл и возвращает DataFrame с агрегированной информацией.

    Args:
        filepath (str): Путь к .pcap файлу.

    Returns:
        pd.DataFrame: DataFrame с колонками ['Destination Port', 'Total Fwd Packets', 'Label'].
                      Label заполняется как 'UNKNOWN'.
    """
    try:
        print(f"🔍 Загружаем файл: {filepath}")
        packets = rdpcap(filepath)
        print(f"✅ Загружено {len(packets)} пакетов")

        # Используем extract_features_from_batch для извлечения признаков
        all_features_df = extract_features_from_batch(packets)

        if all_features_df.empty:
            print("⚠️ В файле не найдено пакетов UDP или TCP.")
            return pd.DataFrame(columns=['Destination Port', 'Total Fwd Packets', 'Label'])

        # Агрегируем по портам
        aggregated_df = all_features_df.groupby('Destination Port').agg({
            'Total Length of Fwd Packets': 'sum',
            'Source IP': 'count'  # Количество пакетов (можем использовать как Total Fwd Packets)
        }).rename(columns={'Source IP': 'Total Fwd Packets'}).reset_index()

        aggregated_df['Label'] = 'UNKNOWN'

        print(f"✅ Сформирован DataFrame с {len(aggregated_df)} уникальными портами.")
        return aggregated_df

    except FileNotFoundError:
        print(f"❌ Файл не найден: {filepath}")
        return None
    except Exception as e:
        print(f"❌ Ошибка при чтении .pcap файла: {e}")
        return None
