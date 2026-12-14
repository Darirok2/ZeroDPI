# ZeroDPI

**Автономная кроссплатформенная система обхода DPI, защиты игр и гибридной маршрутизации на Rust**

ZeroDPI автоматически подбирает и эволюционирует рабочую стратегию под вашего провайдера (ASN), защищает игры, античиты и банковские сервисы, включает встроенный `tg-ws-proxy` для Telegram, синхронизирует настройки с Android и роутером по QR-коду и работает как через современный **Desktop GUI**, так и в **CLI / Трей / Android / OpenWrt**.

> Сайт проекта, живая база стратегий и Live-Радар блокировок: **[zerodpi.space](https://zerodpi.space)** · Telegram-бот: **[@ZeroDPIStatusAgent](https://t.me/ZeroDPIStatusAgent)**

---

## Чем ZeroDPI отличается от обычного `zapret` (`winws.exe`)

| Возможность | Обычный `zapret` | **ZeroDPI v1.0.0** |
| :--- | :--- | :--- |
| **Поиск рабочей стратегии** | Ручной перебор ~20 `.bat` файлов | Генетический автоподбор + живой рейтинг по вашему провайдеру (ASN) с [zerodpi.space](https://zerodpi.space) |
| **Зависимости и движок** | `winws.exe` + `cygwin1.dll` | Нативный Rust-движок поверх `WinDivert` (0 внешних DLL-прослоек) |
| **Защита игр и античитов** | Легко сломать пинг/соединение при неверном фильтре | Жёсткий **Game & Bank LOCK**: `GameFilter=12`, исключение `VALORANT / RiotClient / CS2 / Faceit`, банков и госсайтов |
| **Переключение без разрыва** | Перезапуск процесса и сброс соединений | **Hot-Swap за < 0.1 мс** через `ArcSwap` + автооткат при росте обрывов |
| **Самовосстановление и рефлекс** | Нужно вручную менять листы | Live-рефлекс подхватывает новые блокируемые домены, локальный DoH и автопроверка на своей линии |
| **Telegram** | Только если попал в общий фильтр | Встроенный кроссплатформенный `tg-ws-proxy` + поддержка релея |
| **Интерфейс и экосистема** | Только консоль `.bat` | **Desktop GUI (5 вкладок)**, иконка в трее + расширение браузера, Android APK и сборка для OpenWrt/Keenetic |
| **Перенос на телефон / роутер** | Настройка с нуля на каждом устройстве | Перенос профиля, `tg-ws-proxy` и маршрутов по одному **QR-коду** (`zdpi-sync1:`) |

---

## Быстрый старт (3 шага)

### Windows (рекомендуемый способ — установщик или Portable)
1. Скачайте **`ZeroDPI-Setup-v<версия>-win64.exe`** (установщик) или **`ZeroDPI-v<версия>-win64-portable.zip`** / **`ZeroDPI-v<версия>-win64-cli-portable.zip`** на [zerodpi.space](https://zerodpi.space) или во вкладке **Releases**.
2. Для Portable-архива распакуйте его в любую папку **без кириллицы и пробелов** в пути (например, `C:\ZeroDPI\`).
3. Запустите **`ZeroDPI-GUI.bat`** / `zerodpi-gui.exe` (подтвердите запрос прав администратора — откроется панель **ZeroDPI Desktop**) или классический консольный мастер **`ZeroDPI.bat`**.

### Дополнительно на Windows
- **Трей-менеджер + Расширение браузера:** запустите `zerodpi-tray.exe` и установите расширение из папки `extensions/browser` (в один клик отправляйте проблемный сайт в обход или прямой канал).
- **Обновление без VPN:** клиент автоматически проверяет подпись Ed25519 и берёт свежие стратегии и релизы с зеркала `zerodpi.space` (GitHub — резерв).

### Android и Роутеры
- **Android (`v1.0.0`):** установите **`ZeroDPI-v<версия>-android-arm64.apk`**; работают режимы без root — **Mode A** (локальный SOCKS5/MTProto-прокси) и **Mode C** (цепочка `Happ / sing-box`), а **Mode B (TUN)** временно отключён в UI. Поддерживаются встроенный `tg-ws-proxy`, импорт по **QR-коду** и загрузка личных VPN-подписок (`https://...`, `vless://`, `trojan://`, `hy2://`, `ss://`, `socks5://`, `wg://`).
- **Роутеры (OpenWrt / Keenetic Entware):** готовые статические `musl`-сборки (`aarch64` и `mipsel`) поверх `NFQUEUE` + `nftables` публикуются в Releases (`zerodpi-linux-v<версия>-aarch64-unknown-linux-musl.tar.gz` и `zerodpi-linux-v<версия>-mipsel-unknown-linux-musl.tar.gz`). Если ваш роутер не перешивается (например, TP-Link Archer C6 v4.0), включите на ПК режим **LAN Proxy**.

---

## Честно о границах DPI vs L3 IP-блокировки (`needs_tunnel`)

ZeroDPI принципиально не обманывает пользователя:
- **Блокировки по содержимому / SNI / обрыв на 16 КБ / ТСПУ:** полностью решаются локальным DPI-движком без VPN и потери скорости.
- **Подмена DNS:** решается встроенным локальным DoH (`dns-proxy`).
- **Жёсткая L3-блокировка по IP-адресу** *(пакет физически режется на магистрали до сервера)*: никакая локальная модификация пакетов не пробьёт заблокированный IP напрямую. ZeroDPI честно отделяет такие адреса в категорию **`IpBlocked (needs_tunnel)`** (отдельно от `DnsError`, `MtuBlackhole` и `BrokenIpv6`) и направляет **только их** через ваш личный VPN-ключ или HTTPS-подписку (`https://...` / `Happ / VLESS / Trojan / Hysteria2 / SS / SOCKS5 / WireGuard`), Telegram WS-релей или запасной релей, оставляя весь остальной трафик (банки, госсайты, игры и YouTube/Discord) на максимальной скорости без VPN.

---

<details>
<summary><b>PRO-режим CLI и команды для автоматизации</b></summary>

```powershell
# Полная диагностика системы, прав, конфликтов WinDivert/winws, Riot Guard и связи с Hub
zerodpi.exe doctor

# Разведка блокировок (TLS 1.2/1.3, H2 >=64KB, QUIC, 16KB freeze, IPv6/MTU/DNS)
zerodpi.exe scan

# Эволюционный подбор лучшей стратегии (Быстрый или Полный профиль)
zerodpi.exe evolve --pop 12 --gens 3 --dry-run
zerodpi.exe evolve --pop 24 --gens 6

# Установка и автовосстановление службы Windows с тройной защитой
zerodpi.exe apply <STRATEGY_ID> --apply
zerodpi.exe watch

# Встроенный Telegram WS-proxy и гибридный роутер маршрутов (Direct / DPI / VPN)
zerodpi.exe tg-proxy --listen 127.0.0.1:1080
zerodpi.exe router --listen 127.0.0.1:1090

# Экспорт QR-кода синхронизации для Android и роутера
zerodpi.exe sync-qr --svg sync_qr.svg
```

</details>

<details>
<summary><b>Сборка из исходников</b></summary>

```powershell
git clone https://github.com/Darirok2/ZeroDPI.git
cd ZeroDPI

# Проверка форматирования, линтера, тестов и релизная сборка всего workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --release --workspace --locked
```

Крейты в workspace:
- `crates/zerodpi-engine` — WinDivert + per-process `LAYER_SOCKET`, парсеры TLS/Kyber/HTTP/QUIC v1-v2, десинк, эволюция Geneva, `ArcSwap` Hot-Swap, `tg-ws-proxy`, гибридный роутер, локальный DoH и Live Reflex.
- `crates/zerodpi-core` — конфиги `config.yaml` / `targets.yaml`, нативный SQLite-кэш (`winsqlite3.dll`), диагностика `doctor` и `needs_tunnel`, клиент Hub с Ed25519 и кэшированием, QR/Sync кодек (`zdpi-sync1:`).
- `crates/zerodpi-cli` — основной бинарник `zerodpi.exe`, служба Windows и интерактивный мастер.
- `crates/zerodpi-tray` — иконка системного трея, Native Messaging host и локальный мост для браузерного расширения.
- `crates/zerodpi-gui` — Desktop GUI **Tactical Deck** (`zerodpi-gui.exe` + `ZeroDPI-GUI.bat`).
- `crates/zerodpi-mobile` — нативная библиотека `.so` для Android (`aarch64`).
- `crates/zerodpi-linux` — статический `NFQUEUE` + `nftables` демон для роутеров OpenWrt / Keenetic.

</details>
