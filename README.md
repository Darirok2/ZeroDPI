# ZeroDPI

Нативный **Rust** движок обхода DPI (`WinDivert 2.2.2`) и генетический оптимизатор стратегий в стиле **Geneva** (UMD), работающий поверх уже установленного `zapret-discord-youtube` или полностью автономно.

- **Официальный сайт и рейтинг стратегий (ZeroDPI Hub):** https://zerodpi.space
- **Скачать последнюю сборку (Windows):** https://github.com/Darirok2/ZeroDPI/releases/latest

## Возможности
- **ZeroDPI Hub (`https://zerodpi.space`)**: Ed25519-подписанный рейтинг рабочих стратегий по провайдерам (ASN), отзывы и публичные отчёты диагностик (`/r/<id>`). При желании анонимную авто-отправку диагностик можно отключить флагом `--no-hub-report` или пунктом `[9]` в интерактивном меню.
- **Собственный быстрый Packet Desync Engine** на Rust (~3.6 МБ exe, минимальный расход ОЗУ): `TlsRecordSplit`, `InboundRstShield`, `Wssize` clamp, `Hostfakesplit`, `Multisplit` (`seqovl`), `Multidisorder`, `Fake`, `Fakedsplit`, `Syndata`, QUIC/TLS fake payloads.
- **Низкоуровневые пробы и детектор «зависания на 16 КБ»**: проверка TLS 1.2 / TLS 1.3 с SNI, HTTP/2 GET с вычиткой ≥ 64 КБ, QUIC/HTTP3 и опционально Discord UDP (STUN). Отделяет DPI-блокировку от IP-блока (`needs_tunnel`).
- **Эволюция стратегий (Geneva GA) + SQLite-кэш**: импортирует `.bat`-стратегии `zapret` как стартовую популяцию, скрещивает ветки (`TcpGoogle`, `TcpDiscordMedia`, `TcpGeneral443`, `UdpQuic`, `UdpDiscordVoice`) и сохраняет результаты по каждому провайдеру (ASN) в `data/cache.db`.
- **Отдельная служба Windows `ZeroDPI`**: не перезаписывает оригинальную службу `zapret` (`winws.exe`) и всегда спрашивает перед её остановкой. Включает тройную страховку (`ServicePauseGuard` + `Ctrl+C` + `__watchdog` + бэкап/откат в один клик).
- **Игровой фильтр и VPN-изоляция**: порт GameFilter зафиксирован (`12`), игровые процессы (`VALORANT-Win64-Shipping.exe`, `RiotClientServices.exe`) не прерываются во время игр; опциональная привязка к физическому `ifIdx`.

## Быстрый старт (полностью автономная сборка для Windows)
ZeroDPI работает **сразу из коробки** — даже если `zapret` установлен в нестандартной папке или не установлен вообще (в автономный архив уже включены `bin\WinDivert.dll`, `WinDivert64.sys`, payload-ы `.bin`, базовые `lists\` и 5 встроенных стратегий):

1. Распакуйте архив в любую папку (например, `C:\ZeroDPI`). Ничего настраивать в `config.yaml` не нужно (`zapret_dir: "auto"` сам найдёт ваш `zapret` через реестр/диски или использует встроенные файлы).
2. Запустите **`ZeroDPI.bat`** (правой кнопкой → **Запуск от имени Администратора**).
3. В меню выберите:
   - **`[1]`** Быстрая диагностика (проверит YouTube, Discord, Cloudflare на текущей настройке).
   - **`[2]`** Автоподбор лучшего обхода (поставит активную службу на паузу, подберёт рабочие стратегии и вернёт службу обратно).
   - **`[3]`** Установить/обновить отдельную службу **`ZeroDPI`** с выбранной стратегией из Топ-5 (программа спросит, остановить ли оригинальный `zapret` и включать ли автозапуск).
4. Вернуть оригинальный `zapret` (или остановить/удалить службу `ZeroDPI`) в любой момент можно пунктом **`[4]` Rollback**.

## PRO CLI-режим
Через `ZeroDPI.bat <команда>` или `zerodpi.exe <команда>`:
- `zerodpi scan [--iface system|direct] [--repeats 3] [--json]`
- `zerodpi test <domain> [--repeats 2]`
- `zerodpi doctor`
- `zerodpi export-tunnel [--format happ|singbox|txt] [-o file]`
- `zerodpi seeds --validate`
- `zerodpi engine-check --benchmark-packets 10000`
- `zerodpi evolve [--pop 24] [--gens 8] [--dry-run]`
- `zerodpi backup`
- `zerodpi apply <id_or_hash> [--apply | --dry-run] [--stop-zapret | --keep-zapret] [--no-autostart]`
- `zerodpi rollback [timestamp] [--remove-zerodpi] [--dry-run]`
- `zerodpi uninstall-service [--restore-zapret]`
- `zerodpi watch [--interval 20m] [--threshold 0.75] [--once] [--dry-run]`
- `zerodpi report [-o data/report.html] [--no-hub-report]`
- `zerodpi share [id_or_hash]`
- `zerodpi hub top [--asn AS...] [--import-rank 1]`
- `zerodpi hub submit [id_or_hash]`
- `zerodpi check-update [--json]`
- `zerodpi wizard [--status-only] [--no-update-check]`

## Сборка из исходников
Требуется Rust 1.85+ (edition 2024, проверено на `1.100.1`, target `x86_64-pc-windows-msvc`):
```powershell
cargo test --workspace --offline
cargo build --release --workspace --offline
```
Готовый бинарник будет в `target\release\zerodpi.exe`.
