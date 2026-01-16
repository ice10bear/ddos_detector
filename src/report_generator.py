# report_generator.py

from fpdf import FPDF
import os
from datetime import datetime


def generate_pdf_report(df, reports_dir="../reports"):
    # Путь к шрифтам
    font_path = os.path.join(os.path.dirname(__file__), "..", "fonts")

    pdf = FPDF()
    pdf.add_page()
    pdf.set_auto_page_break(auto=True, margin=15)

    # Добавляем шрифты с поддержкой Unicode
    pdf.add_font("DejaVu", fname=os.path.join(font_path, "DejaVuSans.ttf"), uni=True)
    pdf.add_font("DejaVu", style="B", fname=os.path.join(font_path, "DejaVuSans-Bold.ttf"), uni=True)
    pdf.add_font("DejaVu", style="I", fname=os.path.join(font_path, "DejaVuSans-Oblique.ttf"), uni=True)
    pdf.add_font("DejaVu", style="BI", fname=os.path.join(font_path, "DejaVuSans-BoldOblique.ttf"), uni=True)

    # Устанавливаем основной шрифт
    pdf.set_font("DejaVu", size=12)

    # --- Функция добавления водяного знака поверх контента ---
    def add_watermark(pdf_file):
        watermark_path = os.path.join(os.path.dirname(__file__), "..", "watermark.png")
        if os.path.exists(watermark_path):
            wm_width = 100
            x = (pdf_file.w - wm_width) / 2
            y = (pdf_file.h - wm_width) / 2
            pdf_file.image(watermark_path, x=x, y=y, w=wm_width, h=wm_width)

    # --- Страница обложки ---
    pdf.set_fill_color(230, 230, 230)  # Светло-серый фон
    pdf.rect(0, 0, pdf.w, pdf.h, 'F')  # Заливка фона

    # --- Логотип по центру ---
    logo_path = os.path.join(os.path.dirname(__file__), "..", "logo.png")
    if os.path.exists(logo_path):
        logo_width = 80
        logo_x = (pdf.w - logo_width) / 2
        logo_y = 40
        pdf.image(logo_path, x=logo_x, y=logo_y, w=logo_width)

    # --- Заголовок ---
    pdf.set_font("DejaVu", size=24, style="B")
    pdf.set_text_color(0, 0, 0)
    pdf.set_y(logo_y + logo_width + 10)
    pdf.cell(0, 20, txt="🛡️ Отчёт по анализу DDoS трафика", ln=True, align='C')

    # --- Подзаголовок ---
    pdf.set_font("DejaVu", size=16)
    pdf.cell(0, 10, txt=f"Дата генерации: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", ln=True, align='C')

    # --- "Все права защищены" ---
    pdf.set_y(pdf.h - 30)
    pdf.set_font("DejaVu", size=8)
    pdf.set_text_color(100, 100, 100)  # Блеклый цвет
    pdf.cell(0, 5, txt="Автоматический отчёт сгенерирован системой DDoS детектора.", ln=True, align='C')
    pdf.cell(0, 5, txt="Все права защищены © 2025", ln=True, align='C')

    pdf.add_page()  # Переходим на вторую страницу — начало основного контента

    # --- Основной контент отчёта ---

    # --- Детальный анализ ---
    pdf.set_fill_color(255, 255, 255)  # Белый фон
    pdf.rect(0, 0, pdf.w, pdf.h, 'F')

    pdf.set_text_color(0, 0, 0)
    pdf.set_font("DejaVu", size=18, style="B")
    pdf.cell(0, 20, txt="Детальный анализ DDoS атак", ln=True, align='C')

    # Информация о данных
    pdf.ln(10)
    pdf.set_font_size(10)
    pdf.cell(0, 8, txt="📊 Краткая статистика:", ln=True)
    pdf.cell(0, 8, txt=f"Всего записей: {len(df)}", ln=True)
    pdf.cell(0, 8, txt=f"DDoS записей: {len(df[df['Prediction'] == 'DDoS'])}", ln=True)
    pdf.cell(0, 8, txt=f"NORMAL записей: {len(df[df['Prediction'] == 'NORMAL'])}", ln=True)

    # Таблица с данными
    pdf.ln(10)
    pdf.cell(0, 8, txt="📋 Пример данных:", ln=True)

    col_width = pdf.epw / len(df.columns)  # Ширина колонки
    row_height = 6

    # Заголовки таблицы
    for col in df.columns:
        pdf.cell(col_width, row_height, txt=str(col), border=1)
    pdf.ln()

    # Данные (первые N строк)
    for _, row in df.head().iterrows():
        for col in df.columns:
            pdf.cell(col_width, row_height, txt=str(row[col]), border=1)
        pdf.ln()

    # Графики
    images = [
        ("Распределение пакетов", os.path.join(reports_dir, "packet_distribution.png")),
        ("Порт vs Пакеты", os.path.join(reports_dir, "port_vs_packets.png")),
        ("Сравнение предсказаний", os.path.join(reports_dir, "prediction_comparison.png"))
    ]

    for title, image_path in images:
        if os.path.exists(image_path):
            pdf.add_page()
            add_watermark(pdf)  # Водяной знак поверх страницы
            pdf.set_y(30)  # Небольшой отступ после водяного знака
            pdf.cell(0, 10, txt=title, ln=True, align='C')
            pdf.image(image_path, x=10, w=190)

    # Сохраняем PDF
    pdf_output_path = os.path.join(reports_dir, "ddos_analysis_report.pdf")
    pdf.output(pdf_output_path)

    return pdf_output_path
