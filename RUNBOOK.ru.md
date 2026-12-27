# Terminus для iPad Pro 12.9" 6-го поколения (M2, `iPad14,5` / `iPad14,6`) — 27.0.1 / 24A446

Рабочее дерево собрано из Terminus PR #42 (`feat/ipad14,5-24a446`), устройства
`iPad14,5` (Wi-Fi) и `iPad14,6` (Wi-Fi + Cellular, `J621AP`, подтверждён на
подключённом планшете), сборка `24A446` (xnu-13432.2.10~2). Оба устройства
используют один и тот же `kernelcache.release.ipad14` (sha384
`6f885db5…a7c0ad69fededbeab20e5fdbf2931e8a6` по BuildManifest). Здесь только
права на чтение/запись ядра (KRW) через ANE-баг, без SPTM-байпаса и без
персистентности: после перезагрузки эксплойт запускается заново вручную.

## Окно обновлений — не пропустить

- Terminus работает на iPadOS **27.0 – 27.2.1**. В **27.3** Apple закрыла баг парсера
  ANE (отклонение plane ID > 3) и дыру LZFSE, из которой берётся KASLR slide.
- Не обновляться выше **27.2.1**. Сейчас подписана 27.3.1 — обновление на неё убьёт
  эксплойт.
- Delayed OTA до 27.0.1 действует до **23.01.2027 19:00** по локальному времени —
  это крайний срок, если установка ещё не завершена. После него 27.0.1 получить
  будет нельзя.

## Проверка профиля (без устройства)

Из корня рабочей папки (`C:\Users\Farizz\Documents\Ipad`):

```
tools\python\python.exe tools\verify_ipad14_5.py --terminus terminus --device "iPad14,5"
tools\python\python.exe tools\verify_ipad14_5.py --terminus terminus --device "iPad14,6"
tools\python\python.exe terminus\tests\audit_static.py
```

`verify_ipad14_5.py` сверяет `device_profiles/ipad14,5-24a446.json` /
`device_profiles/ipad14,6-24a446.json`, `sources/krw/target_profile.m` и
`resources/*.hwx` с точным kernelcache из IPSW, заново выводит адреса через
`tools/target_profile.py` и воспроизводит записанное доказательство KASLR/KREAD.
Все три команды должны выдать `PASS`.

Что проверено статически (записано в профиле):
- `static_kernel_base 0xfffffe000700c000`, `image_size 0x4868000`,
  `text_exec_base 0xfffffe000aab0000`, trace ring `0xfffffe000b82ef48` /
  `0xfffffe000b846f48`, scratch `0xfffffe000b843f48+0x2c000`.
- ANE-интерфейс `com.apple.driver.AppleH11ANEInterface`, подтип HWX 5 (H14),
  host stats `umull` по `0xfffffe000aaf9954`.
- В оригинальном профиле зафиксирован runtime-результат: KREAD по смещению
  `+0x400` от `__TEXT_EXEC` совпал с offline-ядром, `KWRITE` (невыровненный,
  `0xd` байт) прошёл с восстановлением соседних байт, capabilities `0xbff`.
- **Не проверено на устройстве в этой сессии:** RemoteCall/Demo на `iPad14,5`
  (в демо нет цели для этого устройства), загрузчик твиков, менеджер пакетов,
  установка IPA.

## Сборка

Нужен macOS с Xcode 27 (SDK iOS 27). На Windows собрать нельзя.

### Вариант A — скрипт на Mac

```
bash scripts/build-unsigned.sh
```

Результат: `build/Terminus-unsigned.ipa` (arm64e, без подписи). Используется
активный Xcode (выбранный через `xcode-select`); переопределить можно
`XCODE_APP=/Applications/Xcode_27.1.app` или `DEVELOPER_DIR=…`. Нужен **Xcode 27
с SDK iOS 27**: на Xcode 26.6 (SDK 26.5) сборка падает на `_Static_assert`
`vm_statistics64` в `krw.m` — в SDK 26.5 другой размер этого типа, а ядро
27.0.1 считает по раскладке 0x1a0/104 поля. В GitHub Actions workflow сам
переключается на раннер `xcode-27` (Xcode 27.1 по умолчанию). Скрипт проверяет
наличие всех `.hwx` в бандле и упаковывает IPA.

Kernelcache: перед сборкой можно скачать точный образ
`python3 scripts/fetch-kernelcache.py` (23 296 892 Б, SHA-256
`8532b3a9…29d2850`, Range-запросы к IPSW Apple, каталог `kernelcache/` в
git не попадает). Если файл `kernelcache/ipad14,5-24A446.im4p` на месте,
скрипт сборки кладёт его в бандл как `kernelcache.ipad14,5-24A446` и
`kernelcache.ipad14,6-24A446` — приложение работает без сети на обеих моделях.
Отключить: `BUNDLE_KERNELCACHE=0`. Подменить:
`KERNELCACHE_IM4P=/path/to/file bash scripts/build-unsigned.sh`.

### Вариант B — GitHub Actions

Запушить дерево `terminus/` в репозиторий GitHub. Workflow
`.github/workflows/build-unsigned.yml` на каждый push и по кнопке:
1. `python3 tests/audit_static.py`
2. `python3 scripts/fetch-kernelcache.py` (best-effort; если Apple CDN отдал
   образ — он попадёт в IPA, если нет — сборка продолжится, приложение скачает
   kernelcache при первом запуске)
3. `scripts/build-unsigned.sh`
4. артефакт `Terminus-unsigned-ipa` → `Terminus-unsigned.ipa`.

### Вариант C — Xcode напрямую

Открыть `Terminus.xcodeproj`, в Signing & Capabilities выбрать свою команду и
уникальный bundle id (например `com.<name>.terminus`, чтобы не конфликтовать с
`com.0xjohnny.Terminus`), собрать на подключённый iPad. Включить Developer Mode
(Настройки → Конфиденциальность и безопасность → Developer Mode), перезагрузить
iPad.

## Установка IPA без подписи

Готовый `Terminus-unsigned.ipa` не устанавливается как есть — его надо
переподписать сертификатом Apple ID:

- **Sideloadly** (Windows/Mac) или **AltStore** — бесплатный Apple ID, подпись
  живёт 7 дней, потом переподписать; платный аккаунт — до года.
- Либо Xcode (вариант C) — тогда IPA не нужен.

Приложение не имеет сторонних entitlements и не использует приватные фреймворки,
поэтому переподпись бесплатным сертификатом проходит.

## Первый запуск

1. Запустить Terminus с iPad (интернет нужен только если kernelcache не вшит в
   бандл: libgrabkernel2 скачает точный образ через `api.appledb.dev`).
2. Тапнуть **Run** или запустить с аргументом `--auto` (флаг есть в `src/main.m`,
   удобно для автоматического прогона тестов; на устройстве аргументы передаются
   через схему Xcode или `xcrun devicectl`).
3. Ожидаемые строки: `KRW_API PROBE PASS`, capabilities `0xbff`, адрес базы ядра
   `0xfffffe004c274000` при slide `0x45268000` (slide меняется каждый бут).
4. Если в логах есть `bulk_session.open` после неудачного запуска — перезагрузить
   iPad и повторить (признак незакрытой ANE-сессии).
5. После перезагрузки KRW пропадает — снова открыть Terminus и нажать Run.

Полезные флаги: `--kaslr-only` (только вычислить slide и закэшировать на бут),
`--krw-proof`, `--fast-bulk-rw-proof`. `--auto --root` — автоматически прогнать
тесты и сразу поднять root.

## ROOT (iPad14,5/6)

Вторая кнопка **ROOT (iPad14,5/6)** делает root для текущего процесса через уже
открытую KRW-сессию (`hw.machine` = `iPad14,5` или `iPad14,6`, `kern.osversion`
= `24A446`):

- идёт по `allproc` → находит свой `proc` по `p_pid` → `p_ro` → `p_ucred`;
- сверяет живые значения `cr_uid`/`cr_ruid`/`cr_svuid` (и `gid`) с `getuid()`/`getgid()`
  до любой записи — при несовпадении ничего не пишет, а печатает скан смещений;
- обнуляет uid/gid в своём `ucred` (с сохранением соседних полей в тех же qword);
- если раскладка не совпала — запасной путь: подставляет указатель на `ucred`
  процесса `launchd` (pid 1) в свой `proc_ro+0x30`.

Ожидаемые строки в логе: `ROOT uid layout check: MATCH`, `ROOT gid layout check:
MATCH`, `KRW_API ROOT PASS uid=0 euid=0 ...`. Всё живёт до перезагрузки.

Первый запуск нового IPA с кнопкой: релиз `unsigned-5f51fc9`.

## Что в дереве

| Путь | Назначение |
|---|---|
| `src/main.m` | UI приложения, `--auto`, прогон тестов KRW |
| `sources/krw/` | эксплойт ANE, профили, HWX-транспорт, KREAD/KWRITE |
| `sources/kaslr/` | резолвер KASLR slide (freed-page LZFSE) |
| `device_profiles/ipad14,5-24a446.json`, `ipad14,6-24a446.json` | доказательные записи профилей |
| `resources/*.hwx` | ANE-карриеры (read/write/zero) |
| `kernelcache/ipad14,5-24A446.im4p` | локальный кэш точного образа (в git не входит, CI качает сам; кладётся в бандл под оба id) |
| `scripts/build-unsigned.sh` | сборка неподписанного IPA на macOS |
| `scripts/fetch-kernelcache.py` | выкачка точного kernelcache из IPSW по Range |
| `.github/workflows/build-unsigned.yml` | сборка IPA в GitHub Actions |
| `tools/target_profile.py`, `tests/audit_static.py` | вывод и проверка профиля |

## Ограничения текущего этапа

- Terminus даёт только KRW. Демо (`demo/`) — RemoteCall для iPhone; цели для
  `iPad14,5` / `iPad14,6` там нет, на iPad его запускать нечего.
- Загрузчик твиков, Sileo-совместимый менеджер `.deb` и установка неподписанных
  IPA поверх KRW — следующие слои, пока не реализованы.
