import streamlit as st
import streamlit_authenticator as stauth
import yaml
from yaml.loader import SafeLoader

# --- СРАЗУ НАСТРАИВАЕМ СТРАНИЦУ ---
st.set_page_config(page_title="Тест аутентификации", layout="centered")

# --- ЗАГРУЗКА КОНФИГА АУТЕНТИФИКАЦИИ ---
with open('config.yaml', encoding='utf-8') as file: # <-- Добавлен encoding='utf-8'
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
# Проверка статуса ДОЛЖНА идти ПОСЛЕ вызова login()
if st.session_state.get('authentication_status'):
    st.success(f"✅ Успешный вход! Добро пожаловать, {st.session_state.get('name')}!")
    authenticator.logout('Logout', 'main')
elif st.session_state.get('authentication_status') is False:
    st.error('❌ Username/password is incorrect')
elif st.session_state.get('authentication_status') is None:
    st.warning('⚠️ Please enter your username and password')

st.write("**DEBUG:** `st.session_state`:", st.session_state)