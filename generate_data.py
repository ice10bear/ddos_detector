import pandas as pd
import numpy as np

np.random.seed(42)

# Генерируем 1000 строк
n_samples = 1000

# Случайные порты
destination_ports = np.random.randint(1, 65536, size=n_samples)

# Количество пакетов: нормальный трафик от 1 до 1000, DDoS — от 1000 до 3000
normal_count = int(0.7 * n_samples)
ddos_count = n_samples - normal_count

normal_packets = np.random.randint(1, 1001, size=normal_count)
ddos_packets = np.random.randint(1001, 3001, size=ddos_count)

# Смешиваем
total_packets = np.concatenate([normal_packets, ddos_packets])
labels = ['NORMAL'] * normal_count + ['DDoS'] * ddos_count

# Перемешиваем данные
shuffled_indices = np.random.permutation(n_samples)
total_packets = total_packets[shuffled_indices]
labels = np.array(labels)[shuffled_indices]
destination_ports = destination_ports[shuffled_indices]

# Создаём DataFrame
df = pd.DataFrame({
    'Destination Port': destination_ports,
    'Total Fwd Packets': total_packets,
    'Label': labels
})

# Сохраняем в файл
df.to_csv('./data/synthetic_data.csv', index=False)
print("✅ Синтетический датасет сохранён в ./data/synthetic_data.csv")
print(df.head(10))