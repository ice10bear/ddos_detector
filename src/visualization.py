import plotly.express as px
import plotly.graph_objects as go
import pandas as pd


def find_column(df, possible_names):
    """
    Ищет колонку в df по списку возможных имён.
    Возвращает имя найденной колонки или None.
    """
    for name in possible_names:
        if name in df.columns:
            return name
    return None


def plot_packet_distribution(df):
    # Ищем колонку с количеством пакетов
    packets_col = find_column(df, [
        'Total Fwd Packets', 'Total Forward Packets', 'Fwd Pkts', 'fwd_pkts', 'Total_Packets',
        'Total Fwd Packet', 'Total Forward Packets', 'fwd_packets', 'Total Forward Packets',
        'Total_Fwd_Packets'
    ])
    if not packets_col:
        available = [col for col in df.columns if 'packet' in col.lower() or 'pkt' in col.lower()]
        raise ValueError(
            f"❌ Не найдена колонка с количеством пакетов. "
            f"Доступные: {available if available else list(df.columns[:10]) + ['...']}"
        )

    # Ищем колонку с меткой
    label_col = find_column(df, ['Label', 'label', 'Class', 'class', 'Attack', 'attack_type'])
    if not label_col:
        raise ValueError("❌ Не найдена колонка 'Label'.")

    fig = px.histogram(
        df,
        x=packets_col,
        color=label_col,
        nbins=20,
        title=f"Распределение количества пакетов ({packets_col})",
        labels={packets_col: 'Количество пакетов'},
        opacity=0.7
    )
    fig.add_vline(x=1000, line_dash="dash", line_color="blue", annotation_text="Порог DDoS")

    fig.update_layout(
        font=dict(color="black"),
        xaxis_title="Количество пакетов",
        yaxis_title="Частота",
        legend=dict(font=dict(color="black"))
    )
    return fig


def plot_scatter_port_vs_packets(df):
    # Ищем колонку с портом
    port_col = find_column(df, [
        'Destination Port', 'Dst Port', 'dst_port', 'Port', 'destination_port',
        'Destination_Port', 'Dst_Port'
    ])
    # Ищем колонку с пакетами
    packets_col = find_column(df, [
        'Total Fwd Packets', 'Total Forward Packets', 'Fwd Pkts', 'fwd_pkts',
        'Total_Fwd_Packets', 'Total_Packets'
    ])

    missing = []
    if not port_col:
        missing.append("колонка с портом")
    if not packets_col:
        missing.append("колонка с пакетами")

    if missing:
        available = list(df.select_dtypes(include=['number']).columns)
        raise ValueError(
            f"❌ Отсутствуют: {', '.join(missing)}. "
            f"Доступные числовые колонки: {available[:10]}{'...' if len(available) > 10 else ''}"
        )

    # Ищем колонку с меткой
    label_col = find_column(df, ['Label', 'label', 'Class', 'class', 'Attack', 'attack_type'])
    if not label_col:
        raise ValueError("❌ Не найдена колонка 'Label'.")

    fig = px.scatter(
        df,
        x=port_col,
        y=packets_col,
        color=label_col,
        title=f"{port_col} vs {packets_col}",
        opacity=0.7
    )
    fig.update_layout(
        font=dict(color="black"),
        xaxis_title=port_col,
        yaxis_title=packets_col,
        legend=dict(font=dict(color="black"))
    )
    return fig


def plot_prediction_comparison(df):
    # Ищем колонку с меткой
    label_col = find_column(df, ['Label', 'label', 'Class', 'class', 'Attack', 'attack_type'])
    # Ищем колонку с предсказанием
    pred_col = find_column(df, ['Prediction', 'prediction', 'Predicted', 'Predict'])
    # Ищем колонку с пакетами
    packets_col = find_column(df, [
        'Total Fwd Packets', 'Total Forward Packets', 'Fwd Pkts', 'fwd_pkts',
        'Total_Fwd_Packets', 'Total_Packets'
    ])

    missing = []
    for col_name, col in [("Label", label_col), ("Prediction", pred_col), ("Total Fwd Packets", packets_col)]:
        if not col:
            missing.append(col_name)

    if missing:
        available = list(df.columns)
        raise ValueError(
            f"❌ Отсутствуют: {', '.join(missing)}. "
            f"Доступные колонки: {available[:10]}{'...' if len(available) > 10 else ''}"
        )

    comparison = df[[label_col, pred_col, packets_col]].copy()
    comparison['correct'] = comparison[label_col] == comparison[pred_col]

    fig = px.scatter(
        comparison,
        x=packets_col,
        y=label_col,
        color='correct',
        symbol=pred_col,
        title="Сравнение предсказаний модели с реальными метками",
        opacity=0.8
    )
    fig.update_layout(
        font=dict(color="black"),
        yaxis_title=label_col,
        xaxis_title=packets_col,
        legend=dict(font=dict(color="black"))
    )
    return fig