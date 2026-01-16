import streamlit as st
import pandas as pd
import joblib
import os
import logging
from datetime import datetime
import tempfile
import streamlit_authenticator as stauth
import yaml
from yaml.loader import SafeLoader
from scapy.all import sniff, IP, UDP, TCP
from threading import Thread
import queue
import plotly.express as px

# --- НОВОЕ: Импорт для логгирования в БД ---
from src.db_logger import init_db, log_analysis, get_history

# --- Импорт для нормализации ---
from src.data_loader import normalize_column_names

# --- Инициализация БД ---
init_db()

# --- Добавляем папку src в sys.path ---
import sys
sys.path.append(os.path.join(os.path.dirname(__file__), "src"))

# --- СРАЗУ НАСТРАИВАЕМ СТРАНИЦУ ---
st.set_page_config(page_title="🛡️ DDoS Детектор", layout="wide")

# --- ЗАГРУЗКА КОНФИГА АУТЕНТИФИКАЦИИ ---
with open('config.yaml', encoding='utf-8') as file:
    config = yaml.load(file, Loader=SafeLoader)

# --- ИНИЦИАЛИЗАЦИЯ AUTHENTICATOR ---
authenticator = stauth.Authenticate(
    config['credentials'],
    config['cookie']['name'],
    config['cookie']['key'],
    config['cookie']['expiry_days']
)

# --- ПОКАЗАТЬ ВИДЖЕТЫ АУТЕНТИФИКАЦИИ ---
try:
    authenticator.login(location='main')
except Exception as e:
    st.error(f"Ошибка аутентификации: {e}")

# --- ИНТЕРФЕЙС ---
if st.session_state.get('authentication_status'):
    # --- Настройки логгирования ---
    logging.basicConfig(level=logging.DEBUG, format='%(asctime)s [%(levelname)s] %(message)s')
    logging.debug("Запуск дашборда...")

    # --- Остальные импорты ---
    from data_loader import load_dataset
    from visualization import plot_packet_distribution, plot_scatter_port_vs_packets, plot_prediction_comparison

    # --- Настройки путей ---
    PROJECT_ROOT = os.path.dirname(__file__)
    REPORTS_DIR = os.path.join(PROJECT_ROOT, "reports")
    os.makedirs(REPORTS_DIR, exist_ok=True)

    # --- Загрузка моделей ---
    @st.cache_resource
    def load_batch_model():
        return joblib.load(os.path.join(PROJECT_ROOT, "models", "best_model.pkl"))

    @st.cache_resource
    def load_stream_model():
        return joblib.load(os.path.join(PROJECT_ROOT, "models", "stream_model.pkl"))

    batch_model = load_batch_model()
    stream_model = load_stream_model()

    st.title("🛡️ Интерактивный DDoS Детектор")

    # --- КНОПКА ВЫХОДА ---
    authenticator.logout('Logout', 'sidebar')

    st.sidebar.header("⚙️ Режим работы")
    mode = st.sidebar.radio("Выберите режим:", ["Пакетный анализ", "Потоковый анализ"])

    if mode == "Потоковый анализ":
        st.subheader("📡 Потоковый анализ трафика (реальное время)")

        # Загружаем feature_names
        required_model_features_path = os.path.join(PROJECT_ROOT, "models", "stream_feature_names.pkl")
        if os.path.exists(required_model_features_path):
            required_features = joblib.load(required_model_features_path)
        else:
            st.error("❌ Файл stream_feature_names.pkl не найден.")
            st.stop()

        # --- Кнопка захвата ---
        interface = st.sidebar.text_input("Интерфейс (например, lo, eth0)", value="lo")

        # Placeholder для результатов
        results_placeholder = st.empty()
        alert_placeholder = st.empty()
        stats_placeholder = st.empty()
        graph_placeholder = st.empty()

        # Хранилище для последних N пакетов
        recent_packets = []
        MAX_RECENT = 50

        # Callback
        def packet_callback(pkt):
            if IP in pkt:
                ip_layer = pkt[IP]
                protocol = ip_layer.proto
                src_ip = ip_layer.src
                dst_ip = ip_layer.dst
                length = ip_layer.len
                ttl = ip_layer.ttl
            else:
                return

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
            }
            packet_queue.put(features)

        # Функция запуска захвата
        def start_sniffing(iface):
            def stop_condition(packet):
                return st.session_state.stop_flag  # Используем session_state

            sniff(iface=iface, prn=packet_callback, store=0, stop_filter=stop_condition)

        # Управление состоянием
        if 'stop_flag' not in st.session_state:
            st.session_state.stop_flag = False

        # Создаём очередь
        packet_queue = queue.Queue()

        # Кнопки управления
        if st.button("🚀 Начать захват трафика"):
            if not st.session_state.stop_flag:
                st.session_state.stop_flag = True
                thread = Thread(target=start_sniffing, args=(interface,))
                thread.start()
                st.success(f"🟢 Захват начат на интерфейсе: {interface}")

        if st.button("🛑 Остановить захват"):
            st.session_state.stop_flag = False
            st.success("🔴 Захват остановлен.")

        # Цикл обработки
        while st.session_state.get('stop_flag', False):
            try:
                pkt_features = packet_queue.get(timeout=1)
                df_batch = pd.DataFrame([pkt_features])

                # Нормализуем
                df_batch = normalize_column_names(df_batch)

                # Оставляем нужные признаки
                df_batch = df_batch.reindex(columns=[col for col in required_features if col in df_batch.columns], fill_value=0)

                # Проверяем наличие признаков
                missing = set(required_features) - set(df_batch.columns)
                if missing:
                    continue

                X_batch = df_batch[required_features]

                # Предсказание
                try:
                    preds = stream_model.predict(X_batch)
                    df_batch['Prediction'] = preds
                    recent_packets.append(df_batch.iloc[0])  # Добавляем в историю
                    if len(recent_packets) > MAX_RECENT:
                        recent_packets.pop(0)

                    # --- Алерт, если DDoS ---
                    if preds[0] == 'DDoS':
                        alert_placeholder.warning("🚨 **Обнаружена атака DDoS!**")

                    # --- Обновляем статистику ---
                    total = len(recent_packets)
                    ddos_count = sum(1 for p in recent_packets if p['Prediction'] == 'DDoS')
                    normal_count = total - ddos_count

                    stats_placeholder.info(
                        f"📊 Последние {total} пакетов: "
                        f"✅ NORMAL={normal_count}, "
                        f"🚨 DDoS={ddos_count}"
                    )

                    # --- Графики ---
                    df_recent = pd.DataFrame(recent_packets)

                    with graph_placeholder.container():
                        st.subheader("📈 Графики анализа трафика (реальное время)")
                        col1, col2 = st.columns(2)

                        with col1:
                            if 'Total Length of Fwd Packets' in df_recent.columns:
                                fig1 = px.histogram(
                                    df_recent,
                                    x='Total Length of Fwd Packets',
                                    color='Prediction',
                                    nbins=20,
                                    title="Распределение размера пакетов"
                                )
                                st.plotly_chart(fig1, use_container_width=True, key="realtime_hist")

                        with col2:
                            if 'Destination Port' in df_recent.columns and 'Total Length of Fwd Packets' in df_recent.columns:
                                fig2 = px.scatter(
                                    df_recent,
                                    x='Destination Port',
                                    y='Total Length of Fwd Packets',
                                    color='Prediction',
                                    title="Port vs Размер пакета"
                                )
                                st.plotly_chart(fig2, use_container_width=True, key="realtime_scatter")

                    # --- Отображаем последние пакеты ---
                    with results_placeholder.container():
                        st.subheader("📦 Последние пакеты")
                        st.dataframe(df_recent[['Source IP', 'Destination IP', 'Destination Port', 'Prediction']].tail(10))

                except Exception as e:
                    st.error(f"❌ Ошибка при предсказании: {e}")
                    continue

            except queue.Empty:
                continue

    else:  # Пакетный анализ
        st.sidebar.header("📂 Загрузка данных")
        uploaded_file = st.sidebar.file_uploader(
            "Выберите CSV или PCAP файл",
            type=["csv", "pcap"],
            help="Поддерживаются файлы .csv и .pcap",
            accept_multiple_files=False
        )

        # --- Убрали датасет по умолчанию ---
        if not uploaded_file:
            st.info("📁 Пожалуйста, загрузите CSV или PCAP файл для начала анализа.")
            st.stop()

        st.info(f"Загрузка файла: `{uploaded_file.name}`...")
        with tempfile.NamedTemporaryFile(delete=False, suffix=f".{uploaded_file.name.split('.')[-1]}") as tmp_file:
            tmp_file.write(uploaded_file.getvalue())
            temp_path = tmp_file.name

        with st.spinner("Анализ файла и подготовка данных..."):
            df = load_dataset(temp_path, use_all_features=True)
            if df is None:
                st.error("❌ Загруженный файл не прошёл валидацию или пуст. Проверьте структуру данных.")
                st.stop()
            os.unlink(temp_path)
            st.success("✅ Данные успешно загружены и подготовлены.")

            ddos_count = len(df[df['Label'] == 'DDoS'])
            log_analysis(
                filename=uploaded_file.name,
                rows_count=len(df),
                ddos_count=ddos_count,
                model_used="best_model.pkl"
            )
            st.success("✅ Результаты анализа сохранены в исторю.")

        # --- Основная логика ---
        if not df.empty:
            # --- Статус-панель ---
            st.sidebar.subheader("📋 Статус")
            st.sidebar.info(f"Всего записей: {len(df)}")
            st.sidebar.info(f"NORMAL: {len(df[df['Label'] == 'NORMAL'])}")
            st.sidebar.info(f"DDoS: {len(df[df['Label'] == 'DDoS'])}")
            st.sidebar.info(f"UNKNOWN: {len(df[df['Label'] == 'UNKNOWN'])}")
            st.sidebar.info(f"Предсказания: {'Да' if 'Prediction' in df.columns else 'Нет'}")

            # --- Фильтры (динамические) ---
            st.sidebar.subheader("🔧 Фильтры")

            # Фильтр по метке
            unique_labels = df['Label'].unique().tolist()
            selected_labels = st.sidebar.multiselect("Фильтр по метке:", options=unique_labels, default=unique_labels)

            # Динамические фильтры для числовых колонок
            numeric_cols = df.select_dtypes(include=['int', 'float']).columns.tolist()
            if 'Label' in numeric_cols:
                numeric_cols.remove('Label')

            # Ограничиваем количество фильтров (например, первые 5 числовых колонок)
            for col in numeric_cols[:5]:
                min_val = float(df[col].min())
                max_val = float(df[col].max())
                default_min, default_max = min_val, max_val

                # Логика для адаптации фильтра (например, порты до 65535)
                if 'Port' in col:
                    default_max = min(default_max, 65535)
                # Ограничение для пакетов или байтов
                if 'Packet' in col or 'Bytes' in col or 'Length' in col:
                    default_max = min(default_max, df[col].quantile(0.99))

                selected_range = st.sidebar.slider(
                    f"Фильтр: {col}",
                    min_value=min_val,
                    max_value=max_val,
                    value=(default_min, default_max)
                )
                df = df[
                    (df[col] >= selected_range[0]) &
                    (df[col] <= selected_range[1])
                ]

            # Применяем фильтр по метке в конце, после числовых
            filtered_df = df[df['Label'].isin(selected_labels)]

            st.sidebar.success(f"Показано {len(filtered_df)} из {len(df)} записей после фильтрации.")

            # --- Отображение отфильтрованных данных ---
            st.subheader("📊 Данные из файла (отфильтрованные):")
            st.dataframe(filtered_df.head())

            # --- Подготовка признаков для модели ---
            feature_columns = [col for col in filtered_df.columns if col not in ['Label', 'Prediction']]

            # --- Загружаем имена признаков модели ---
            try:
                required_model_features_path = os.path.join(PROJECT_ROOT, "models", "feature_names.pkl")
                if os.path.exists(required_model_features_path):
                    required_model_features = joblib.load(required_model_features_path)
                    st.info(f"✅ Загружены имена признаков из файла: {len(required_model_features)} шт.")
                else:
                    if hasattr(batch_model, 'feature_names_in_'):
                        required_model_features = list(batch_model.feature_names_in_)
                        st.info(f"✅ Извлечены имена признаков из модели: {len(required_model_features)} шт.")
                    else:
                        st.error("❌ Не удалось определить список признаков модели.")
                        st.stop()
            except Exception as e:
                st.error(f"❌ Ошибка при загрузке списка признаков модели: {e}")
                st.stop()

            # Проверяем, есть ли все необходимые признаки
            missing_model_features = set(required_model_features) - set(feature_columns)
            if missing_model_features:
                st.error(f"❌ Отсутствуют необходимые признаки для модели: {sorted(missing_model_features)}")
                predictions_available = False
            else:
                predictions_available = True

                # Используем ВСЕ признаки, в правильном порядке
                features = filtered_df[required_model_features]

                with st.spinner("Модель анализирует данные (все признаки)..."):
                    try:
                        predictions = batch_model.predict(features)
                        filtered_df['Prediction'] = predictions
                        st.success("✅ Предсказания модели успешно получены (на основе всех признаков).")
                    except Exception as e:
                        st.error(f"❌ Ошибка при выполнении предсказания: {e}")
                        filtered_df['Prediction'] = 'ERROR'
                        predictions_available = False

            if predictions_available:
                st.subheader("🔍 Результаты предсказания (отфильтрованные):")
                display_cols = [col for col in filtered_df.columns if col != 'Prediction'] + ['Prediction']
                st.dataframe(filtered_df[display_cols].head(20))

                # --- Проверка наличия колонок для визуализации ---
                required_viz_cols = ['Destination Port', 'Total Fwd Packets']
                missing_viz_cols = [col for col in required_viz_cols if col not in filtered_df.columns]
                if missing_viz_cols:
                    st.warning(f"⚠️ Для визуализации отсутствуют колонки: {missing_viz_cols}. Графики будут пропущены.")
                else:
                    st.info("✅ Все необходимые колонки для визуализации присутствуют.")

                # --- Визуализация (адаптивная) ---
                st.subheader("📈 Графики анализа трафика")
                col1, col2, col3 = st.columns(3)

                with col1:
                    if 'Total Fwd Packets' in filtered_df.columns:
                        try:
                            fig1 = plot_packet_distribution(filtered_df)
                            st.plotly_chart(fig1, use_container_width=True, key="plot_dist")
                        except Exception as e:
                            st.error(f"❌ Ошибка при построении гистограммы: {e}")
                    else:
                        st.info("Колонка 'Total Fwd Packets' отсутствует. График пропущен.")

                with col2:
                    if 'Destination Port' in filtered_df.columns and 'Total Fwd Packets' in filtered_df.columns:
                        try:
                            fig2 = plot_scatter_port_vs_packets(filtered_df)
                            st.plotly_chart(fig2, use_container_width=True, key="plot_scatter")
                        except Exception as e:
                            st.error(f"❌ Ошибка при построении scatter plot: {e}")
                    else:
                        st.info("Колонки 'Destination Port' или 'Total Fwd Packets' отсутствуют. График пропущен.")

                with col3:
                    if 'Total Fwd Packets' in filtered_df.columns:
                        try:
                            fig3 = plot_prediction_comparison(filtered_df)
                            st.plotly_chart(fig3, use_container_width=True, key="plot_compare")
                        except Exception as e:
                            st.error(f"❌ Ошибка при построении сравнения: {e}")
                    else:
                        st.info("Колонка 'Total Fwd Packets' отсутствует. График пропущен.")

                # --- Анализ подозрительного трафика ---
                suspicious_traffic = filtered_df[filtered_df['Prediction'] == 'DDoS']
                st.subheader("⚠️ Подозрительный DDoS трафик (отфильтрованный)")
                if not suspicious_traffic.empty:
                    st.info(f"Найдено {len(suspicious_traffic)} подозрительных записей.")
                    st.dataframe(suspicious_traffic.head(1000))
                    st.download_button(
                        label="📥 Скачать все подозрительные записи (CSV)",
                        data=suspicious_traffic.to_csv(index=False),
                        file_name="suspicious_ddos.csv",
                        mime="text/csv",
                        key="download_suspicious"
                    )
                else:
                    st.success("✅ Подозрительных записей не найдено.")
            else:
                st.warning("Предсказания недоступны из-за ошибки выше.")
        else:
            st.warning("Датасет пуст или не содержит данных.")

        # --- Сравнение моделей ---
        st.subheader("🧠 Сравнение ML-моделей")

        if st.button("📊 Запустить обучение и сравнение"):
            with st.spinner("Обучение моделей..."):
                from src.trainer import train_and_compare_models
                results_df = train_and_compare_models()

                if results_df is not None and not results_df.empty:
                    st.write("### Результаты сравнения моделей:")
                    try:
                        numeric_cols = results_df.select_dtypes(include='number').columns
                        if not numeric_cols.empty:
                            styled_df = results_df.style.highlight_max(axis=0, subset=numeric_cols, props='background-color:lightgreen;')
                        else:
                            styled_df = results_df
                        st.dataframe(styled_df)
                    except Exception as e:
                        print(f"⚠️ Ошибка при подсветке: {e}. Отображаем без подсветки.")
                        st.dataframe(results_df)
                else:
                    st.warning("Не удалось получить результаты сравнения моделей.")

        # --- Экспорт в PDF ---
        st.subheader("📄 Экспорт отчёта")

        if st.button("📥 Сформировать PDF-отчёт"):
            with st.spinner("Генерация PDF..."):
                try:
                    from report_generator import generate_pdf_report
                    pdf_path = generate_pdf_report(filtered_df, REPORTS_DIR)
                    with open(pdf_path, "rb") as f:
                        st.download_button(
                            label="⬇️ Скачать PDF",
                            data=f,
                            file_name="ddos_analysis_report.pdf",
                            mime="application/pdf",
                            key="download_pdf_report"
                        )
                except Exception as e:
                    st.error(f"❌ Ошибка при формировании отчёта: {e}")

        # --- 📁 Архив отчётов ---
        st.subheader("📂 Архив отчётов")

        report_files = [f for f in os.listdir(REPORTS_DIR) if f.endswith(".pdf")]
        report_files.sort(reverse=True)

        if report_files:
            for report_file in report_files:
                report_path = os.path.join(REPORTS_DIR, report_file)
                file_time = datetime.fromtimestamp(os.path.getctime(report_path)).strftime("%Y-%m-%d %H:%M")

                with open(report_path, "rb") as f:
                    st.download_button(
                        label=f"⬇️ {report_file} ({file_time})",
                        data=f.read(),
                        file_name=report_file,
                        mime="application/pdf",
                        key=f"download_report_{report_file}"
                    )
        else:
            st.info("📁 Нет сохранённых отчётов")

        # --- 📚 ИСТОРИЯ АНАЛИЗОВ ---
        st.subheader("📚 История проведённых анализов")
        history_data = get_history(limit=20)
        if history_
            history_df = pd.DataFrame(
                history_data,
                columns=["ID", "Время", "Файл", "Всего строк", "DDoS строк", "Модель"]
            )
            st.dataframe(history_df)
        else:
            st.info("История пуста.")

elif st.session_state.get('authentication_status') is False:
    st.error('Username/password is incorrect')
elif st.session_state.get('authentication_status') is None:
    st.warning('Please enter your username and password')