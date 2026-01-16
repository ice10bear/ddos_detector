# generate_test_pcap.py
from scapy.all import *
import os

# Создаем папку data, если её нет
os.makedirs("data", exist_ok=True)

# Создаем список пакетов
packets = []

# Генерируем 100 пакетов UDP на порт 80
for i in range(100):
    # Создаем IP-пакет
    ip = IP(dst="8.8.8.8")
    # Создаем UDP-пакет на порт 80
    udp = UDP(dport=80)
    # Объединяем и добавляем в список
    packet = ip/udp
    packets.append(packet)

# Записываем пакеты в файл
wrpcap("data/test_small.pcap", packets)

print("✅ Файл test_small.pcap успешно создан в папке data/")