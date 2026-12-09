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

После успешной сборки и запуска из папки изделия:

```bash
docker compose -f compose.yaml -f compose.mailpit.yaml exec -T auth dpkg-query -W
docker compose -f compose.yaml -f compose.mailpit.yaml exec -T auth ldd /app/smp_auth
docker compose -f compose.yaml -f compose.mailpit.yaml images
docker image inspect "$(docker compose -f compose.yaml -f compose.mailpit.yaml images -q auth)"
```

Сохраните вывод и зафиксируйте точные версии APT, ID локального образа и digest загруженных образов. Используйте сведения Ubuntu Security для пакетов Noble. Для Docker-образов PostgreSQL и Mailpit инвентаризацию следует вести по их digest. Порядок импорта CycloneDX приведён в инструкции стенда Dependency-Track.

## Статический анализ

Для полного прогона нужен установленный инструментарий C++20, Drogon с поддержкой PostgreSQL, dev-пакеты OpenSSL/libcurl, CMake и clang-tidy. Из папки изделия:

```bash
cmake -S . -B build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DBUILD_TESTING=ON
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
clang-tidy -p build src/http/*.cpp src/services/*.cpp src/repositories/*.cpp src/password/pbkdf2_password_hasher.cpp src/validation/*.cpp
```

Для локальных протоколов задействован `g++ -std=c++20 -Wall -Wextra -Wpedantic -Iinclude`. Тесты сопоставлены с исходниками `src/password/stub_password_hasher.cpp`, `src/validation/registration_validator.cpp`, `src/password/pbkdf2_password_hasher.cpp` и `src/services/recovery_codes.cpp`. Последние два собраны с `-lcrypto`. В отдельном статическом прогоне использован `-fanalyzer` с ограничением времени 15 секунд на единицу трансляции.
