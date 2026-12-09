# Порядок воспроизведения проверок AUTH

Коммит — `0fdf8e933c91917038964dcb1ebc699c9fe330de`. Протоколы `build.log`, `gcc-analyzer.log` и `dast-preflight.log` относятся к среде подготовки комплекта. Для нового прогона сохраняйте вывод в отдельные файлы.

## Сборка и DAST

Выполнять из папки `01-Изделие`. Нужны Docker Compose и Windows PowerShell 5.1 или PowerShell 7. Использовать выделенную локальную БД: штатные E2E-сценарии создают записи и изменяют состояние тестовых учётных записей. В тестовом SMTP-профиле cookie Secure выключен, а SMTP работает внутри тестовой сети без TLS.

1. Скопируйте `.env.example` в `.env`. Впишите собственный `POSTGRES_PASSWORD` для локального стенда. Установите `AUTH_HTTP_HOST_PORT=8081` и `AUTH_POSTGRES_HOST_PORT=5433`. Порт AUTH нужен COORD при запуске в отдельной сети. Для испытания только AUTH ограничьте входящий доступ брандмауэром хоста.
2. Запустите AUTH, PostgreSQL и Mailpit:

```powershell
docker compose -f compose.yaml -f compose.mailpit.yaml up -d --build
Invoke-RestMethod http://127.0.0.1:8081/health
```

3. Выполните штатные проверки регистрации, входа, сброса пароля, ролей и выхода:

```powershell
$authUrl = 'http://127.0.0.1:8081'
$mailpitUrl = 'http://127.0.0.1:8025'
.\tests\signup_e2e.ps1 -BaseUrl $authUrl
.\tests\login_lockout_e2e.ps1 -BaseUrl $authUrl -MailpitUrl $mailpitUrl
.\tests\password_reset_e2e.ps1 -BaseUrl $authUrl -MailpitUrl $mailpitUrl
.\tests\full_login_e2e.ps1 -BaseUrl $authUrl -MailpitUrl $mailpitUrl
.\tests\access_logout_e2e.ps1 -BaseUrl $authUrl -MailpitUrl $mailpitUrl
```

4. Для AUTH-30 запустите COORD отдельно по инструкции `docs/AUTH_README.md`, раздел AUTH-30. Адрес из контейнера COORD — `ACCOUNTS_URL=http://host.docker.internal:8081`; порт COORD на хосте — 8080. Затем из папки AUTH:

```powershell
.\tests\coord_integration_e2e.ps1 -AuthUrl $authUrl -CoordUrl http://127.0.0.1:8080
```

5. Сохраните вывод сценариев, дату, версии компонентов и код завершения. Версии и коды в `dast-results.json` относятся к текущему комплекту.

## Инвентаризация образа для SCA

Выполняйте из корня репозитория на машине с Docker, Python 3.10+ и доступом к Ubuntu и OSV. Контейнер для чтения метаданных запускается без сети и не поднимает HTTP-сервис.

```bash
docker build --pull --iidfile auth-image.iid -t smp-auth:sca ./01-Изделие
python3 прогоны/sca_runtime.py "$(cat auth-image.iid)" --osv
```

В PowerShell вместо `"$(cat auth-image.iid)"` можно передать `(Get-Content auth-image.iid -Raw).Trim()`. Образ идентифицируется по ID, а фактические версии — по данным dpkg, включая суффиксы Ubuntu, архитектуру и версию исходного пакета. В `прогоны/sca-runtime/` появятся `SBOM-изделия.runtime.cdx.json`, `packages.json`, `dpkg-query.tsv`, `ldd.txt`, файлы `copyright/`, сводка лицензий и, после успешного запроса OSV, `osv-results.json`. Спецификация SBOM инвентаризирует установленные deb-пакеты и отмечает неполноту графа, поскольку зависимости не восстанавливаются для каждого пакета.

### Лицензии и метрики

Сверьте тексты в `copyright/` с [SPDX](https://spdx.pikov.expert/), включая дополнительные условия, составные выражения и исключения. Для каждого проверенного пакета подготовьте запись в JSON-массиве. Поля совпадают с `packages.json` для `name`, `version`, `arch`, `copyright_sha256`. Дополните их проверенным `expression` (выражение SPDX) и `category` (`permissive`, `reciprocal_or_restrictive` или `mixed`). Разбирайте категорию `mixed` явно по обязанностям при распространении. Непроверенные записи попадут в `unknown`.

```bash
python3 прогоны/sca_runtime.py "$(cat auth-image.iid)" --licenses reviewed-licenses.json --osv
```

`license-metrics.json` даёт число компонентов, распределение по проверенным выражениям и категориям, неизвестные лицензии и число отсутствующих copyright. Если glibc и другие пакеты базового образа входят в результат, они тоже учитываются в метриках. Скопируйте подтверждённый runtime SBOM в `02-SBOM-изделия/` и обновите таблицу и отчёт фактическими данными.

### Сверка уязвимостей

Из `osv-results.json` перенесите в таблицу триажа каждый выявленный ID, исходный пакет и номер сборки. Запись OSV может относиться к другому бинарному пакету из тех же исходников. Сопоставьте её с установленным бинарным пакетом и официальным статусом Noble, затем проверьте применимость по функции и конфигурации AUTH. Для каждой позиции сохраните вердикт «затрагивает», «не затрагивает» с причиной либо «исправлено» с версией исправления. Если доказательств пока нет, укажите «на рассмотрении» и перечислите недостающие данные. Пустая выдача OSV означает отсутствие совпадений ответа на дату запроса.

Отдельно проверьте `libtrantor1`, `libjsoncpp25` и `libpq5` по их `source` и `source_version`. Пример решения о достижимости пути уязвимости находится в [VEX к CVE-2026-11856](../03-Отчет-SCA/VEX-CVE-2026-11856.md). Для импорта и подтверждения метрик см. [инструкцию Dependency-Track](../стенд-dependency-track/README.md).

## Статический анализ

Для полного прогона нужен установленный инструментарий C++20, Drogon с поддержкой PostgreSQL, dev-пакеты OpenSSL/libcurl, CMake и clang-tidy. Из папки изделия:

```bash
cmake -S . -B build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DBUILD_TESTING=ON
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
clang-tidy -p build src/http/*.cpp src/services/*.cpp src/repositories/*.cpp src/password/pbkdf2_password_hasher.cpp src/validation/*.cpp
```

Для локальных протоколов задействован `g++ -std=c++20 -Wall -Wextra -Wpedantic -Iinclude`. Тесты сопоставлены с исходниками `src/password/stub_password_hasher.cpp`, `src/validation/registration_validator.cpp`, `src/password/pbkdf2_password_hasher.cpp` и `src/services/recovery_codes.cpp`. Последние два собраны с `-lcrypto`. В отдельном статическом прогоне использован `-fanalyzer` с ограничением времени 15 секунд на единицу трансляции.
