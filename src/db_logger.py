# src/db_logger.py
import sqlite3
from datetime import datetime
import os

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "history.db")

def init_db():
    """Создаёт таблицу, если она не существует."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS analyses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            filename TEXT NOT NULL,
            rows_count INTEGER,
            ddos_count INTEGER,
            model_used TEXT
        );
    """)
    conn.commit()
    conn.close()

def log_analysis(filename: str, rows_count: int, ddos_count: int, model_used: str = "Unknown"):
    """Сохраняет запись о проведенном анализе."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO analyses (timestamp, filename, rows_count, ddos_count, model_used)
        VALUES (?, ?, ?, ?, ?)
    """, (datetime.now().isoformat(), filename, rows_count, ddos_count, model_used))
    conn.commit()
    conn.close()

def get_history(limit: int = 100):
    """Возвращает последние N записей из истории."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        SELECT id, timestamp, filename, rows_count, ddos_count, model_used
        FROM analyses
        ORDER BY timestamp DESC
        LIMIT ?
    """, (limit,))
    rows = cursor.fetchall()
    conn.close()
    return rows