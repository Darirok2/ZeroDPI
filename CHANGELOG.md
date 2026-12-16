# История изменений (Changelog)

Все заметные изменения в **ZeroDPI** документируются в этом файле.

## [1.0.1] — 2026-12-16 — Нативный GUI, Happ-подписки и пинг VPN, Flowseal TG-WS и Android Mode B

> Стабильный выпуск ветки `v1.0.1` (итог развития `beta.1` → `beta.16`): нативный Win32/Direct2D GUI, обновлённый выбор и пинг VPN-серверов на ПК и Android, единый `tg-ws-proxy` на порту `14443`, системный Android `Mode B` (`TUN + DoH`), постоянная release-подпись APK и усиление безопасности всех компонентов.

### Новое и улучшенное
- **VPN-подписки и выбор серверов (ПК и Android):** поддержка **Xray-core JSON** (массивы и одиночные конфиги для VLESS, Trojan, Shadowsocks, WireGuard, SOCKS, HTTP + Reality/TLS/gRPC/WS/xhttp), лимит загрузки подписки поднят до 16 МБ, исправлена потоковая обработка `keep-alive` / `Content-Length` / `chunked` в `https_fetch.rs`. Реализован компактный выбор серверов в стиле Happ (модальный лист на ПК и Bottom Sheet на Android): чипы фильтрации по странам, поиск, многопоточный SSRF-безопасный TCP-пинг, сортировка по пингу, выбор самого быстрого сервера в 1 клик и явная кнопка удаления подписки.
- **Нативный GUI без WebView2 (Windows):** интерфейс переведён на чистый Win32 + Direct2D (`~50–55 МБ` ОЗУ без процессов Edge), синхронизирован fallback Web UI.
- **Telegram WS-Proxy (единый порт `14443`, ПК и Android):** тёплый пул `WsPool`, нейтральный SNI-фронтинг (`sprinthost.ru`) с полной WebPKI-проверкой `*.telegram.org`, чистая обработка недоступного IPv6 без `os error 10051` и де-элевация `tg://proxy` через shell-токен `explorer.exe`.
- **Android без Root + постоянная release-подпись:** системный `Mode B` (`TUN + DoH`), плитка быстрых настроек, эволюционный автоподбор `TLS 1.3 + 20 КБ` и постоянный release-keystore (можно обновлять APK поверх без удаления).
- **Усиление безопасности, установщика и стабильности:** комплексный аудит и харденинг движка, CLI/службы, DNS/DoH, Edge/LAN-прокси, роутера, трея, расширения браузера (добавлен автотест `extensions/popup.test.cjs`), усиленная очистка ярлыков `ZeroDPI Tray` в меню «Пуск» с `SHChangeNotify`, а также добавлены файлы [LICENSE](LICENSE) (MIT) и [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md) для подписи через SignPath Foundation.

## [1.0.1-beta.12] — 2026-12-16 — Нативный GUI без Edge, Flowseal-паритет TG-WS (ПК и Android) и Android Mode B TUN

> **Главное в этом обновлении (сводно за Beta.2 → Beta.12):**
> - **Windows GUI без WebView2:** чистый **Win32 + Direct2D** (~50–55 МБ ОЗУ, без чёрного окна и лишних процессов Edge).
> - **Единый и быстрый Telegram WS (`127.0.0.1:14443`):** пул `WsPool`, нейтральный SNI-фронтинг, чистый IPv6 без `os error 10051` и де-элевация `tg://proxy` на ПК.
> - **Полноценный Android без Root:** системный `Mode B` (`TUN + DoH`), плитка шторки и полный паритет по `TG-WS` и автоподбору.

### Desktop GUI (Windows)
- **Нативный рендер `Win32 + Direct2D + DirectWrite` (`native_ui/`):** полный отказ от `tao`/`wry`/WebView2 — устранён баг с чёрным/пустым окном после фона и сна, нет дочерних процессов `msedgewebview2.exe`, потребление ОЗУ снизилось до ~50–55 МБ.
- **Стабильность и эргономика:** защита от запуска второго экземпляра окна (`single-instance mutex`), корректное центрирование, скролл и перенос кнопок под любой DPI, сохранение активной стратегии и состояния прокси после перезапуска, автоприменение лидера #1 сразу по окончании автоподбора.

### Telegram WS-Proxy (ПК и Android)
- **Единый порт `14443`:** убраны конфликты с портом `1080` других утилит; на Android старые сохранённые конфиги автоматически мигрируют `127.0.0.1:1080 → 127.0.0.1:14443`.
- **Flowseal-паритет транспорта:** нейтральный SNI-фронтинг (`sprinthost.ru`) с полной WebPKI-валидацией сертификата `*.telegram.org` (`TelegramFrontedCertVerifier`), тёплый пул `WsPool` (`pool.rs`, ступенчатый прогрев 350 мс, TTL 25 с, проверка живости сокета `is_socket_alive()`), 2-ступенчатый cooldown без блокировки рабочих `DC2`/`DC4`.
- **Полный MTProto Obfuscated2 + SOCKS5:** маршрутизация `DC`, media (`kws{dc}-1`) и test (`/apiws_test`), корректная обработка `0x05`-заголовков MTProto, поддержка `wss://`, `ws://`, `cfproxy://домен` и «голого» домена в интерфейсе ПК и Android.
- **Чистый IPv6, статус и запуск без второй копии клиента:** `connect_tcp_smart` и `connect_protected_tcp` больше не затирают таймаут IPv4 ошибкой отключённого IPv6 (`os error 10051` / `ENETUNREACH`) и пропускают мёртвый IPv6; ожидаемые таймауты непинованных `DC1`/`DC3`/`DC5` без релея больше не засоряют статус жёлтым спамом при здоровых `DC2`/`DC4`. На Windows `tg://proxy` открывается через shell-токен `explorer.exe`, не запуская вторую копию Telegram/AyuGram.

### Android без Root
- **Системный `Mode B` (`ZeroDpiVpnService` TUN + DoH):** перехват трафика без Root (`10.88.0.2/32`), встроенный DoH (`1.1.1.1`/`8.8.8.8`), плитка быстрых настроек `ZeroDpiTileService`, поиск и исключения приложений (банки, госсервисы, игры), память профилей под Wi-Fi / 4G с откатом.
- **Паритет автоподбора и `TG-WS` с ПК:** проверка `TLS 1.3 + 20 КБ`, загрузка Топ-схем с `zerodpi.space`, нейтральный SNI-фронтинг в проверке Telegram DC (`probe_single_dc`), сохранение всего списка оценённых кандидатов между перезапусками и статус `DC2/DC4 активны · MTProto + WSS готов`.

### Ядро, диагностика, установщик и трей
- **Единая диагностика:** кольцевой трассировщик `trace_latest.log` (`trace.rs`) и выгрузка отчёта `zerodpi-diag-*.txt` в 1 клик во вкладке «Диагностика» (без секретов и VPN-ключей).
- **Установщик и система:** фиксы конфликтов `WinDivert` при обновлении/перезапуске (`os error 32` / `os error 1058`), запоминание включённого `TG-WS` после перезагрузки ПК и скрытие лишних ярлыков `ZeroDPI-Tray` из меню «Пуск» и рабочего стола.

## [1.0.1-beta.1] — 2026-12-15 — Beta Test Release
### Что нового и исправлено для тестового бета-выпуска
- **HTTPS VPN-подписки с защитой от SSRF:** в Desktop GUI (`03 МАРШРУТЫ`) и Android (`Маршруты`) поддержана загрузка подписок `https://...` (plaintext, base64, sing-box JSON, `Trojan`, `Hysteria2`/`hy2://`, `VLESS WS/gRPC/Reality`, `Shadowsocks`, `SOCKS5`, `WireGuard`) с выбором узла и кнопкой обновления подписки.
- **Предрелизный харденинг ядра и роутера:** ограничение буфера фрагментов MTProto и устранение deadlock полнодуплексного WS-прокси (`tokio::try_join!`), трекинг `server_isn` по `SYN+ACK` для окна 16 КБ, ограничение `tg-ws` в `zerodpi-router` подсетями Telegram DC, правило `prerouting` ACK/RST в `zerodpi-linux` и исправленная `.NET ZipFile`-распаковка в `updater.rs`.
- **Windows GUI, трей и установщик:** неадминский запуск `zerodpi-tray.exe`, корректный `WM_CLOSE`/`WM_DESTROY`/`TaskbarCreated`, owner-SID ACL на `tray-bridge.token`, 300 с idle-shutdown GUI, точная проверка Origin-порта, авто-UAC при `NEEDS_ELEVATION:` в установщике, `wait_for_service_stopped`, `unregister_tray_autostart()` и полная очистка при удалении.
- **Android и CI/CD:** сериализованный lifecycle `ZeroDpiProxyService`, `exclude_package` + `auto_detect_interface` + `hijack-dns` в экспорте Happ, подсказка Mode A на пульте, кросс-сборка Linux-роутеров (`aarch64` и `mipsel`) в контейнерах `ghcr.io/cross-rs` и ссылка на бота `@ZeroDPIStatusAgent`.

## [1.0.0] — 2026-12-14 — Full Ecosystem
### Новое
- **Desktop GUI (`Z-903`, `crates/zerodpi-gui`, `ZeroDPI-GUI.bat`):** лёгкий 7-вкладочный интерфейс в стиле **Tactical Deck** (`Пульт`, `Подбор`, `Маршруты`, `TG-WS`, `Диагностика`, `QR-Синхр.`, `Настройки`) на одноразовом loopback-коде обмена → `HttpOnly; SameSite=Strict` cookie + CSRF + строгом CSP (`script-src 'self'`), с безопасной остановкой службы (`stop-service`) без удаления и подтверждаемым rollback.
- **Кроссплатформенный QR-Sync (`Z-905`):** экспорт/импорт конфигурации, стратегии, `tg-ws-proxy` и списка `needs_tunnel` между ПК, Android и роутером (`zdpi-sync1:` + встроенный SVG/терминальный генератор QR).
- **Android-клиент (`Z-814`, `v1.0.0` / `versionCode 10`):** нативное ядро `.so` (`aarch64`), встроенный `tg-ws-proxy`, 3 режима совместимости с VPN (`Happ / sing-box`), единый визуальный стиль Tactical Deck и сканер QR-синхронизации.
- **Роутеры Linux (`Z-815`, `crates/zerodpi-linux`):** статические `musl`-сборки для OpenWrt / Keenetic Entware (`aarch64`, `mipsel`) поверх `NFQUEUE` + `nftables` и автосборка в CI.
- **Трей и расширение для браузера (`Z-821`):** `zerodpi-tray.exe` + `extensions/browser` (`v1.0.0`) для переключения режимов и добавления доменов в один клик, с атомарной записью токен-файла и жёстким owner-only DACL (`0o600` / SDDL).
- **Умное ядро и сетевой иммунитет (Этапы 1–7):**
  - Привязка обхода по процессам (`WINDIVERT_LAYER_SOCKET`, `Z-910`) и расширенная защита игр/античитов (`VALORANT`, `Riot`, `CS2`, `Dota 2`, `Faceit`, `EAC`, `BEService`).
  - Встроенный кроссплатформенный `tg-ws-proxy` (`Z-802`) с поддержкой релея и режима `LAN Proxy` (обязательная аутентификация при LAN/non-loopback бинде).
  - Анти-16КБ троттлинг, адаптивный `YouTube WS` и парсер `--lua-desync` (`Z-913`), а также пассивный `Live Connection Reflex` с жёстким exclude-листом банков (`Z-911`).
  - Гибридный автопилот-роутер `Direct / DPI / Личный VPN` (`Z-902`), локальный DoH (`Z-809`), разделение причин `needs_tunnel` vs `DnsError` / `MtuBlackhole` / `BrokenIpv6` / `WhitelistSuspected` (`Z-823`).
  - Синхронизация проверенных Ed25519-стратегий с `zerodpi.space` с обязательной локальной проверкой перед `ArcSwap` hot-swap (`Z-901`) и быстрым автооткатом при деградации (`Z-824`).
  - Безопасное самообновление (`Z-811`): Ed25519-подпись Hub для зеркал, `--github-fallback` принимает неподписанный SHA-256 только напрямую с `github.com/Darirok2/ZeroDPI`.
- **Безопасные настройки по умолчанию и бренд:** обезличенная телеметрия включена по умолчанию в `config.example.yaml` (`auto_report: true`, `isp_lookup: "auto"`, отключается в UI/конфиге без передачи приватных и пользовательских доменов), `discord_any_udp_port: false` для максимальной защиты пинга игр, единый векторный логотип `assets/brand/` (SVG, PNG, ICO), интеграция с **ZeroDPI-Hub v2.0.0** (`zerodpi.space`), упаковка GUI, трея, иконок и расширения браузера в `release.yml`.
- **Предрелизное усиление и HTTPS-подписки VPN:**
  - Полная поддержка HTTPS-подписок VPN (`https://...`, base64/plaintext/sing-box JSON, `Trojan`, `Hysteria2`, `VLESS`, `SS`, `SOCKS5`, `WireGuard`) с защитой от SSRF, выбором узла и автообновлением в Desktop GUI и Android.
  - Исправлен жизненный цикл трея Windows (`WM_CLOSE` / `TaskbarCreated` / owner-only `tray-bridge.token` SID ACL), non-admin автозапуск трея из elevated GUI, строгий Exact-Port CORS, idle-shutdown таймаут, non-blocking `spawn_blocking` IPC и гонка `probe_gen` отмены подбора.
  - Усилен Windows Setup (`--no-elevate`, wait-for-stop службы, очистка иконок браузерного расширения при удалении), Android (`exclude_package` + `hijack-dns` в Happ, сериализованный runtime `ZeroDpiProxyService`), полнодуплексный `MTProto WS` + `SYN+ACK` ISN tracking, `zerodpi-linux` prerouting ACK/RSTshield и `ZeroDPI-Hub` (`SIGTERM`, 24h prune, `--config` без токена в `ps`, `/download/cli-portable` и метаданные ассетов).

## [0.4.2] — 2026-12-11
### Исправлено
- **Совместимость режима `[2]` / `--keep-zapret` с проверкой конфликтов:** при явном выборе пользователя «оставить `zapret` и запустить `ZeroDPI` поверх» команда службы теперь автоматически получает флаг `--allow-coexist` вместо отказа при старте.
- **Быстрый fail-fast при сбое запуска службы (`start_service`):** если служба перешла в `SERVICE_STOPPED` с ненулевым кодом ошибки во время старта, ожидание прекращается сразу с точным кодом выхода вместо 15-секундного ожидания таймаута.

## [0.4.1] — 2026-12-11
### Исправлено
- **Совместимость с `zapret-discord-youtube 2.0.0` и автономность WinDivert:** добавлен проверенный SHA-256 хеш `WinDivert.dll` из `zapret-win-bundle` / Flowseal `2.0.0` в `ALLOWED_WINDIVERT_DLL_SHA256`, чтобы ZeroDPI работал поверх сборок 2.0.0 без ошибки `WinDivert.dll SHA-256 mismatch`.
- **Приоритет локальной папки `bin\`:** `find_windivert_dll` и `service_host` теперь в первую очередь ищут и проверяют целостность `WinDivert.dll` + `WinDivert64.sys` в папке `bin\` рядом с `zerodpi.exe`, а затем в `zapret_dir\bin\`.
- **Автономная упаковка релиза:** GitHub Actions скачивает официальный `WinDivert-2.2.2-A.zip`, проверяет SHA-256 архива и извлечённых `WinDivert.dll` / `WinDivert64.sys` и включает `bin\` напрямую в `ZeroDPI-*-win64-portable.zip`.

## [0.4.0] — 2026-12-11
### Безопасность
- **Целостность WinDivert и системных библиотек:** добавлена проверка pinned SHA-256 хешей `WinDivert.dll` / `WinDivert64.sys` с отклонением symlink/reparse-точек, усилен порядок поиска DLL (`SetDefaultDllDirectories` + `LoadLibraryExW`), загрузка `winsqlite3.dll` зафиксирована в `System32`.
- **Изоляция SCM-службы (`SYSTEM`):** бинарники, конфиг и `active_policy.json` копируются в защищённые `%ProgramFiles%\ZeroDPI` и `%ProgramData%\ZeroDPI` с проверкой DACL (`Win32AclGuard`) от записи непривилегированными пользователями; в режиме службы отключён поиск по CWD/диску.
- **Проверка политик, `autottl` и бэкапов:** строгая валидация путей payload-файлов (только `*.bin`/hex до 4096 байт, защита от traversal), лимит `zdpi1:` 16 КБ, безопасный разбор `autottl`, SHA-256 манифест бэкапов (`manifest.sha256`), валидация timestamp и `ImagePath`, лимит удержания (20 копий).
- **Усиленный клиент Хаба (`G-08`, `G-15`):** поддержка `X-ZeroDPI-Sig-V2` + `X-ZeroDPI-Timestamp` + `X-ZeroDPI-Nonce` и ротации ключей, принудительный HTTPS (кроме loopback), лимит ответа 1 МБ, фильтрация приватных/пользовательских доменов из телеметрии (allowlist публичных хостов) и режим `storage.isp_lookup: manual`.

### Надёжность и движок
- **Устойчивый WinDivert-цикл и SCM (`G-06`, `G-07`):** обработка ошибок `RecvEx`/`SendEx` с fail-open реинжектом, защита от LSO нулевой длины, зависимость службы от `BFE` и автоперезапуск при сбоях; `ServiceRestoreGuard` и улучшенный `ServicePauseGuard` с гарантированным откатом при частичной остановке и защитой от `ERROR_ACCESS_DENIED` в watchdog.
- **Разделение кэша и улучшение эволюции (`G-05`, `G-09`, `G-13`, `G-22`):** изоляция `live` vs `sim` и версий движка (`engine_version`) в SQLite; запрет кэширования невалидных политик (`invalid_policy`); контрольная проверка доступности сети (`network_down`); повторная верификация Топ-3 финалистов в live-эволюции и экранирование LIKE-запросов в `get_strategy`.
- **Watch, игры и изоляция потока (`G-10`, `G-11`, `G-12`, `G-14`, `G-20`, `G-21`):** автоматический проверенный откат при деградации в `watch --auto-apply`, расширенный список процессов Riot/Vanguard и отмена по Ctrl+C/таймауту, автодетект физического `ifIdx` (в обход VPN/TUN), настраиваемый `probe.enable_discord_voice`, строгий scope `InboundRstShield`/`wssize` + `rst_ttl_threshold`, очистка кэша conntrack при hot-swap, атомарная запись конфигов (`AppPaths`) и защита `run-policy` от конфликта с `winws`/`GoodbyeDPI` (`--allow-coexist`).

## [0.3.7] — 2026-12-11
### Исправлено
- **Пробы YouTube GGC (`HTTP 204`/`304`):** ответ без тела теперь корректно засчитывается как `OK`, убран ложный вердикт `DPI_RST` на `rr*---sn-*.googlevideo.com/generate_204`.
- **Discord Media Stream (`2053`/`8443`):** отключена некорректная HTTP/2-проба на медиа-портах (`tls12` и `tls13` сохранены), убраны ложные 5-секундные таймауты и занижение `DS VOICE` до `0%` на Хабе.
- **Метрики групп в ZeroDPI Hub:** `YT GGC`, `DS VOICE` (`stun` + `gateway` + `discord.media:443`) и `DS STREAM` (`2053`/`8443` + `cdn`) разделены и считают устойчивые оценки вместо сброса всей группы из-за одного хоста.
- **Отрисовка консоли Windows:** включён `ENABLE_VIRTUAL_TERMINAL_PROCESSING`, прогресс-бар считывает реальную ширину окна через `GetConsoleScreenBufferInfo` и очищает строку (`\r\x1b[2K`) — текст больше не «плывёт» при изменении размера окна.

### Улучшено (Генетический алгоритм v2)
- **Successive Halving (канареечная фильтрация):** слабые стратегии отсекаются на 2–3 ключевых доменах до полного прогона и не засоряют SQLite-кэш.
- **Hub Warm-Start:** перед стартом эволюции клиент подмешивает Ed25519-подписанные Топ-5 стратегий с `https://zerodpi.space` для вашего ASN.
- **MAP-Elites (разнообразие Топ-5):** итоговая пятёрка сохраняет лучших представителей разных семейств техник (`hostfakesplit`, `multidisorder`, `tlsrec_split`, `seqovl`, `fakedsplit`, `multisplit`) вместо клонов.
- **Безопасный `badseq_increment`:** мутации и `repair_branch` удерживают сдвиг вне TCP-окна сервера.

### Добавлено
- Показ реальной пропускной способности (`KB/s` / `MB/s`) в таблице `zerodpi scan` на пробах ≥ 16 КБ.
- Команда `zerodpi test <домен>` — точечная диагностика любого сайта за пару секунд.
- Команда `zerodpi doctor` — проверка конфликтов служб/процессов (`zapret`/`GoodbyeDPI`/`WinDivert`), прав админа, защиты игр Riot и связи с `zerodpi.space`/GitHub.
- Команда `zerodpi export-tunnel --format happ|singbox|txt` — экспорт доменов `needs_tunnel` для split-tunnel.
- Пункты интерактивного меню **`[I]`** (импорт кода `zdpi1:...`) и **`[D]`** (инструменты, Doctor, тест сайта и менеджер `list-general-user.txt` / `list-exclude-user.txt`).
- Автоматическое заполнение описания релизов на GitHub из `CHANGELOG.md`.

## [0.3.6] — 2026-12-11
### Добавлено
- Встроенная read-only проверка обновлений на GitHub Releases (`zerodpi check-update [--json]`, пункт **`[U]`** в меню и проверка при старте Мастера).
- Настройка `hub.check_updates` в `config.yaml` и флаг `--no-update-check`.

## [0.3.5] — 2026-12-11
### Исправлено
- Поддержка декодирования `Transfer-Encoding: chunked` и корректная обработка TLS EOF в клиенте `ZeroDPI Hub` для работы через Cloudflare.
- Переключение URL Хаба по умолчанию (`hub.txt`) на `https://zerodpi.space`.

## [0.3.4] — 2026-12-11
### Добавлено
- Обезличенная автоотправка отчётов диагностик и победивших стратегий на `ZeroDPI Hub` (`hub.auto_report`, флаг `--no-hub-report` и переключатель `[9]` в меню).
- Команды `zerodpi share`, `zerodpi import`, `zerodpi hub top` и `zerodpi hub submit` с проверкой Ed25519-подписи.

## [0.3.3] — 2026-12-10
### Добавлено
- Первый автономный релиз на Rust (`zerodpi-engine`, `zerodpi-core`, `zerodpi-cli`) поверх `WinDivert 2.2.2`.
- Нативный Packet Desync Engine (`Fake`, `Hostfakesplit`, `Multisplit`, `Multidisorder`, `TlsRecordSplit`, `Wssize`, `InboundRstShield`), генетический оптимизатор в стиле Geneva, SQLite-кэш, отдельная служба Windows `ZeroDPI`, `backup`/`rollback`/`watch`/`report.html`.
