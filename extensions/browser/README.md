# ZeroDPI Quick Bypass (Browser Extension)

Manifest V3 расширение для Chrome / Microsoft Edge, работающее в связке с `zerodpi-tray` через аутентифицированный loopback-мост `http://127.0.0.1:18499`.

## Возможности

- Отображение светофора состояния службы ZeroDPI (`Green` / `Yellow` / `Red`), активной стратегии и счётчиков desync/reflex.
- Добавление домена текущей активной вкладки в `lists/list-general-user.txt` в 1 клик (**«Сайт не грузится — добавить в обход»**).
- Добавление домена текущей вкладки в `lists/list-exclude-user.txt` (**«Исключить»**).
- Горячее обновление списков службы (`POST /reload` -> IPC `ReloadLists`) без перезапуска.

## Установка (Developer Mode)

1. Запустите **ZeroDPI Desktop** или локальный трей:
   ```powershell
   zerodpi-tray.exe --zapret-dir .
   ```
   При первом запуске токен моста автоматически сохраняется в `%LOCALAPPDATA%\ZeroDPI\tray-bridge.token`.
2. Откройте `chrome://extensions` (или `edge://extensions`) и включите **Режим разработчика** (*Developer mode*).
3. Нажмите **Загрузить распакованное расширение** (*Load unpacked*) и выберите папку `extensions/browser`.
4. Откройте popup расширения, раскройте блок **«Подключение к zerodpi-tray (127.0.0.1)»**, скопируйте 64-символьный Bearer-токен из вкладки **⚙ НАСТРОЙКИ → Копировать токен расширения** в ZeroDPI Desktop (или через меню трея) и нажмите **«Сохранить токен»**.

## Безопасность

- Мост `zerodpi-tray` принимает подключения **только** на loopback-адресе (`127.0.0.1`).
- Все маршруты состояния и изменения списков (`/status`, `/add-bypass`, `/add-exclude`, `/reload`) защищены 256-битным `Authorization: Bearer <token>` с постоянным временем сравнения (constant-time XOR).
- Перед записью в `lists/*.txt` домен проходит строгую валидацию и нормализацию без путей, пробелов и управляющих символов.
