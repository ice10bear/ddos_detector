def detect_ddos_simple(df, threshold=1000):
    """
    Простое правило: если Total Fwd Packets > threshold → возможно, DDoS
    """
    suspicious = df[df['Total Fwd Packets'] > threshold]
    return suspicious