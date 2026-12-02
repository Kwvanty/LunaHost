# LunaHost — backend для Hostless

В этом репозитории находится только серверная часть мессенджера Luna. Название App в Hostless: **`lunahost`**. Само имя App — это название ресурса в панели; публичный HTTPS URL Hostless выдаёт отдельно после создания и успешного деплоя.

## Архитектура

- `Luna` (Hostless Site) отдаёт статический интерфейс из корня `site materials`.
- `lunahost` (Hostless App) запускает Flask API.
- Hostless Managed PostgreSQL хранит аккаунты, документы, сообщения, индексы синхронизации, служебные записи и бинарные вложения. Отдельный Persistent Disk для этой версии не требуется.
- Большие черновики и настройки интерфейса остаются локально в браузере; синхронизируемые сообщения и вложения хранятся на сервере.

**Не переключайте `DATABASE_URL` на SQLite.** На Hostless корневая файловая система приложения доступна только для чтения и очищается в некоторых временных каталогах при запуске. `LUNA_HOSTLESS=1` заставляет приложение остановиться, если не подключена PostgreSQL-база.

## Настройка Hostless App

Создайте App из репозитория `https://github.com/Kwvanty/LunaHost.git`:

| Поле | Значение |
|---|---|
| App name | `lunahost` |
| Deploy Branch | `main` |
| Build System | Detect automatically |
| Working Directory | `/` |
| Build Command | оставить пустым (Railpack определяет Python и ставит `requirements.txt`) |
| Start Command | `waitress-serve --threads=16 --listen=0.0.0.0:$PORT app:app` |
| Health Check Path | `/healthz` |
| Replicas | `1` |

### Создайте PostgreSQL и свяжите её с `lunahost`

В Hostless откройте Databases → Create Database → PostgreSQL. Дайте базе, например, имя `luna-db`. При подключении к App включите Link to an app и выберите `lunahost`. Hostless должен добавить переменную `DATABASE_URL` в Environment Variables приложения. Убедитесь, что переменная появилась.

Свободная квота Hostless общая для аккаунта, а не отдельная для Luna: по актуальной документации это до 0.5 vCPU, 1 GiB RAM и 512 MiB database storage на все ресурсы аккаунта вместе. Если другие Apps/Databases используют квоту, бесплатная часть для Luna будет меньше. Проверяйте Billing/Usage в панели Hostless.

### Environment Variables на `lunahost`

Добавьте переменные в Settings → Environment Variables:

```env
LUNA_HOSTLESS=1
LUNA_SECRET=<стабильная случайная строка>
LUNA_CORS_ORIGINS=<точный HTTPS URL Hostless Site>
LUNA_TRUST_PROXY=1
PUBLIC_URL=<точный HTTPS URL App lunahost>
BOT_TOKEN=<токен Telegram-бота>
BOT_USERNAME=Luna_2Code_bot
WEBHOOK_SECRET=<случайный секрет из букв, цифр, _ и ->
BOT_WIDGET_ENABLED=1
```

`DATABASE_URL` должен быть создан через Link to an app; не вставляйте его в Git и не публикуйте.

Сгенерировать `LUNA_SECRET` можно локально:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Сохраните значение в Hostless. **Не меняйте `LUNA_SECRET` после запуска.** Оно участвует в проверке паролей. Смена значения приведёт к тому, что существующие пользователи не смогут войти со старым паролем.

Если у вас есть старый `secret.key`, его содержимое нужно использовать в `LUNA_SECRET` при миграции старой SQLite-базы, а не генерировать новое значение. Старые данные можно перенести скриптом `migrate_sqlite_to_postgres.py` (см. ниже).

`PUBLIC_URL` — адрес самого App `lunahost`, а не GitHub URL и не URL статического сайта. Он используется для Telegram webhook. `LUNA_CORS_ORIGINS` — наоборот, адрес опубликованного Site `Luna`.

## Настройка Hostless Site

Создайте Site из `https://github.com/Kwvanty/Luna.git`:

| Поле | Значение |
|---|---|
| Deploy Branch | `main` |
| Working Directory | `/` |
| Build Command | оставить пустым |
| Output Directory | `.` |

В `site materials/index.html` замените значение `content` у `<meta name="luna-api-base">` на точный публичный HTTPS URL App `lunahost`, без `/api` в конце. Сохраните изменение и отправьте его в репозиторий `Luna`.

Порядок настройки CORS:

1. Создайте Site, чтобы Hostless показал его публичный адрес.
2. В `lunahost` установите `LUNA_CORS_ORIGINS` равным точному origin Site, включая `https://`, без завершающего `/`.
3. Создайте/разверните App `lunahost`, получите его публичный HTTPS URL и укажите этот URL в `PUBLIC_URL`.
4. В `site materials/index.html` укажите тот же публичный URL `lunahost` в `meta name="luna-api-base"`, затем отправьте обновление в репозиторий `Luna`.
5. Проверьте `https://<адрес-lunahost>/healthz`: ожидаемый ответ содержит `"ok": true`, `"database_backend": "postgres"` и `"persistent_storage": true`.

Для дополнительных адресов (например, отдельного production-домена) можно перечислить точные origins в `LUNA_CORS_ORIGINS` через запятую. Не используйте `*`.

## Вложения и лимиты

Бинарные вложения хранятся в PostgreSQL в `BYTEA`, а не в папке контейнера. Для защиты небольшой базы установлены ограничения: максимум 25 MiB на один файл, 30 MiB вложений на аккаунт и 160 MiB общего объёма файлов. При исчерпании лимита API вернёт ошибку, а не запишет файл во временную папку. Политика хранения вложений-историй очищает просроченные story-файлы.

## Одноразовая миграция старой SQLite-базы

Если у вас сохранилась резервная копия прежней базы:

1. Сохраните старые `luna.sqlite3`, папку `blobs` и точное содержимое `secret.key`.
2. Создайте PostgreSQL и настройте `DATABASE_URL` и `LUNA_SECRET` локально (не присылайте эти значения в чат и не коммитьте их).
3. Установите зависимости: `pip install -r requirements.txt`.
4. Запустите:

```bash
python migrate_sqlite_to_postgres.py "C:\\path\\to\\luna.sqlite3" --blob-dir "C:\\path\\to\\blobs"
```

Скрипт добавляет записи, которых ещё нет в целевой базе. Он не удаляет и не перезаписывает существующие строки. Перед миграцией сделайте копию обеих баз. Если SQLite-база и старый `secret.key` уже утрачены, восстановить прошлые аккаунты этим скриптом невозможно.

## Локальный запуск

Для локальной разработки можно не задавать `DATABASE_URL`: тогда используется SQLite в `data/luna.sqlite3`, а вложения сохраняются в `data/blobs/`.

```bash
pip install -r requirements.txt
python app.py
```

Локально укажите `LUNA_CORS_ORIGINS=http://127.0.0.1:8000,http://localhost:8000` и откройте статический сайт локальным сервером из папки `site materials`.

## Безопасность

- Не добавляйте `.env`, настоящие `bot_settings.txt`, токены Telegram, `DATABASE_URL`, `LUNA_SECRET` и пароли в GitHub.
- Права владельца назначаются только по `LUNA_ADMIN_UID`, а не по совпадению ника.
- Запросы к API после входа подписываются ключом пользователя; пароль не отправляется серверу в открытом виде.
- CORS ограничивает браузерные запросы конкретными origins. CORS не заменяет аутентификацию и подписи API.
- На Hostless используйте одну реплику для этой версии: состояние presence и уведомление о новых изменениях сейчас находятся в памяти процесса.
