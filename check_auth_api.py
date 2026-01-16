# check_auth_api.py
import streamlit_authenticator as stauth
import inspect

print("Версия streamlit-authenticator:", stauth.__version__ if hasattr(stauth, '__version__') else 'неизвестна')

# Проверяем сигнатуру Hasher.__init__
init_sig = inspect.signature(stauth.Hasher.__init__)
print(f"Hasher.__init__ принимает аргументы: {init_sig}")

# Проверяем, есть ли у Hasher метод generate
if hasattr(stauth.Hasher, 'generate'):
    gen_sig = inspect.signature(stauth.Hasher.generate)
    print(f"Hasher.generate принимает аргументы: {gen_sig}")
else:
    print("Метод Hasher.generate не найден.")

# Проверяем, есть ли статический метод generate
if hasattr(stauth, 'Hasher') and hasattr(stauth.Hasher, 'generate'):
    # Попробуем вызвать его как статический метод (если он есть)
    print("Попытка вызова Hasher.generate как статический метод (без инициализации)...")
    try:
        # Это маловероятно, но вдруг
        static_hash = stauth.Hasher.generate('test_password')
        print(f"Статический вызов сгенерировал: {static_hash}")
    except Exception as e:
        print(f"Ошибка статического вызова: {e}")

# Попробуем вызвать Hasher() без аргументов
print("\nПопытка создать экземпляр Hasher() без аргументов...")
try:
    hasher_instance = stauth.Hasher()
    print(f"Hasher() создан успешно: {type(hasher_instance)}")
    # Проверим generate у экземпляра
    if hasattr(hasher_instance, 'generate'):
        print("Метод generate найден у экземпляра.")
        # Попробуем вызвать generate с паролем
        print("Попытка вызова generate(password) у экземпляра...")
        try:
            hash_result = hasher_instance.generate('test_password')
            print(f"Хеш для 'test_password': {hash_result}")
        except Exception as e_gen:
            print(f"Ошибка вызова generate(password): {e_gen}")
    else:
        print("Метод generate НЕ найден у экземпляра.")
except Exception as e_init:
    print(f"Ошибка при создании экземпляра Hasher(): {e_init}")
