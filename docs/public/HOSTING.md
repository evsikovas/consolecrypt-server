# Установка собственного сервера ConsoleCrypt

> То же самое на сайте: [Docker Compose](https://consolecrypt.dev/guide#server-docker), [Kubernetes](https://consolecrypt.dev/guide#server-setup),
> [установка и параметры по способам](https://consolecrypt.dev/guide#server-settings).
> Same on the website: [installation and parameters by method](https://consolecrypt.dev/guide#server-settings).

Сервер хранит учётные записи, сведения об устройствах и зашифрованные данные
хранилищ. Расшифровка происходит в клиенте; SSH-соединения клиент устанавливает
непосредственно с вашими хостами.

Выберите один способ: [Docker Compose на одном сервере](#docker-compose)
или [Kubernetes/k3s через Helm](#kubernetes-helm). Оба запускают только API
с PostgreSQL и SMTP. Домен `sync.example.org`, адрес базы и почтовые настройки
в примерах нужно заменить своими. Все команды выполняются из корня исходников,
если не указано иначе.

Примеры закреплены за **текущим выпуском сервера** — той же версией, что в
`server/Cargo.toml` ветки `main`. В Docker это одна переменная
`CC_SERVER_VERSION`, в Helm — `appVersion` chart; при выпуске новой версии они
меняются вместе с ней (проверяется в CI). Образ
`ghcr.io/evsikovas/consolecrypt-server:<версия>` собран для `linux/amd64` и
`linux/arm64`; опубликованный тег не перезаписывается. Для полностью
воспроизводимой установки закрепите digest из файла `server-image.json`
в GitHub Release нужной версии.

Что умеет текущий сервер и как это включается:

| Возможность | Настройка | По умолчанию |
|---|---|---|
| Синхронизация хранилищ, доверие устройств, подписи запросов | `CC_REQUIRE_REQUEST_PROOF` | включено |
| [Защита от входа с нового устройства](#защита-от-входа-с-нового-устройства) | `CC_DEVICE_PROTECTION_ENABLED` | выключено |
| [Совместный доступ](SHARING.md): хосты, группы, секреты, Kubernetes, базы данных | `CC_OBJECT_SHARING_ENABLED` и флаги типов | выключено |
| [Общие заметки](#общие-заметки) к общим объектам | `CC_SHARED_NOTES_ENABLED` | выключено |
| [Команды](#команды) (общие хранилища) | `CC_TEAMS_ENABLED` | включено |
| [Enterprise-вход](ENTERPRISE.md) через IdP (OIDC) или Active Directory (LDAP) | `CC_AUTH_MODE=enterprise` | `standard` |
| [Квоты и лимиты запросов](#квоты-и-лимиты-запросов) | `CC_QUOTAS_V2_ENABLED`, `CC_RATE_LIMIT_MODE` | квоты включены, лимиты в режиме `observe` |

Все параметры сервера с допустимыми значениями, значениями по умолчанию и путями
Helm перечислены в [CONFIGURATION.md](CONFIGURATION.md). Как задать любой из них
в Docker Compose, `docker run`, Helm, JSON-файле или systemd, с готовыми
примерами, — в разделе [Как задать любой параметр](#как-задать-любой-параметр).
English: [configuration methods and worked examples](#english).

## Docker Compose

Установка на одном сервере без Kubernetes.

### Что понадобится

Linux-сервер с Docker Engine, Docker Compose **2.24.4 или новее** (либо 5.x),
Python **3.9 или новее** и свободным диском для PostgreSQL 16. Для HTTPS нужны
домен с DNS A/AAAA на этот сервер и доступные извне TCP-порты 80 и 443.
UDP 443 используется Caddy для HTTP/3; при его блокировке остаётся HTTPS по TCP.
На этих портах не должен одновременно работать другой proxy.

Вариант рассчитан на один узел: PostgreSQL без репликации, API и необязательный
Caddy. Постоянные данные лежат в Docker volumes. Настройте резервные копии
вне этого узла и автозапуск Docker после перезагрузки.

Файлы: [compose.yaml](../../server/deploy/docker/compose.yaml),
[Caddyfile](../../server/deploy/docker/Caddyfile),
[справочник переменных](../../server/deploy/docker/.env.example).
Старый `server/docker-compose.yml` остаётся отдельным вариантом для разработки
с пересборкой исходников и записью писем в файлы.

### Получите пример и создайте приватную конфигурацию

Для Docker возьмите **текущую `main`**. Генератор записывает в приватный
`server.env` версию сервера примера, например:

```text
CC_SERVER_VERSION=0.2.12
```

Compose берёт образ `ghcr.io/evsikovas/consolecrypt-server:$CC_SERVER_VERSION`.
Вместо тега можно задать точный образ: `CC_SERVER_IMAGE=ghcr.io/evsikovas/consolecrypt-server@sha256:…`
(digest из `server-image.json` в GitHub Release). Сервер сам сообщает в `/v1/meta`
ссылку на исходники своей сборки; `CC_SOURCE_CODE_URL` нужен только для
изменённой сборки (см. [LICENSING.md](LICENSING.md)).

В отдельном терминале Bash:

```sh
set -euo pipefail
git clone --branch main --single-branch https://github.com/evsikovas/consolecrypt-server.git
cd consolecrypt-server
export CC_COMPOSE_FILE="$PWD/server/deploy/docker/compose.yaml"
export CC_INSTALL_DIR="$HOME/.config/consolecrypt-docker"
export CC_API_ORIGIN="https://sync.example.org"
umask 077
docker context show
docker compose version

python3 server/deploy/docker/init-config.py \
  --directory "$CC_INSTALL_DIR" --domain sync.example.org
```

Проверьте, что выбран Docker нужного сервера. Генератор создаёт каталог с правами
0700 и `server.env` с правами 0600 **вне исходников**, генерирует разные случайные
пароли администратора PostgreSQL и пользователя приложения, а SMTP-пароль
спрашивает без отображения. При существующем `server.env` он откажется продолжать:
повторная генерация пароля не меняет пароль уже созданной базы.

Укажите SMTP host, отправителя, порт, режим TLS и логин. Для 587 обычно нужен
`starttls`, для 465 — `tls`; отправитель должен быть разрешён вашим SMTP.
Для частной установки без почты добавьте генератору `--mail-disabled`:
подтверждать email тогда должен администратор, автоматический сброс по почте
работать не будет. Подтверждение email и подписи запросов остаются обязательными.

Не добавляйте `server.env` в Git, не выполняйте `source server.env` и не выводите
`docker compose config` без `--quiet`: итоговая конфигурация содержит пароли.
Не включайте `set -x`. Compose берёт значения из `--env-file`, но одноимённые
переменные текущего shell имеют приоритет: используйте чистый терминал.
Подробности — в [документации Docker об интерполяции](https://docs.docker.com/compose/how-tos/environment-variables/variable-interpolation/).
Доступ к Docker daemon позволяет читать переменные контейнера; ограничьте его
администраторами. Общего механизма `*_FILE` у сервера нет (из файлов читаются
только секреты enterprise-входа): пароль базы передаётся отдельным
`CC_DATABASE_PASSWORD`, без помещения в URL. Shell-wrapper для distroless не нужен.

### Запустите PostgreSQL, API и HTTPS

Сохраните функцию в этом терминале и используйте её для следующих команд:

```sh
cc_compose() {
  docker compose --env-file "$CC_INSTALL_DIR/server.env" \
    -f "$CC_COMPOSE_FILE" --profile https "$@"
}

cc_compose config --quiet
cc_compose pull
cc_compose run --rm --no-deps caddy caddy validate --config /etc/caddy/Caddyfile
cc_compose up -d --wait --wait-timeout 180
cc_compose ps
```

PostgreSQL и API должны стать `healthy`; Caddy — `running`.
Сервер использует встроенную проверку `/readyz` в бинарном файле: устанавливать
в образ `curl` или shell не требуется. При первом старте PostgreSQL создаёт
роль `consolecrypt`, которая владеет своей базой, но не является суперпользователем.
Затем API применяет миграции. Зависимости с `service_healthy` описаны в
[документации Compose](https://docs.docker.com/compose/how-tos/startup-order/).

Caddy получает и продлевает доверенный сертификат автоматически. Для этого DNS,
маршрутизация и входящие порты должны работать; статус `running` ещё не доказывает,
что сертификат выдан. Подробности — [Automatic HTTPS](https://caddyserver.com/docs/automatic-https).
Сертификаты сохраняются в `caddy_data`, настройки Caddy — в `caddy_config`.

API опубликован на **127.0.0.1:8080** хоста. PostgreSQL 5432 не опубликован,
метрики отключены. Caddy передаёт серверу только `/v1`, `/v1/*`, `/healthz`,
`/readyz` и `/account`, `/account/*`; корень сайта вернёт 404. Сайт или аналитика
не устанавливаются. По умолчанию `CC_WEB_ACCOUNT=false` и `CC_PUBLIC_URL` пуст:
`/account` отвечает 404, письма (HTML и текст, язык — `CC_MAIL_LANGUAGE`, `ru` или
`en`) предлагают вставить код в приложение и не упоминают веб-страницу.

Чтобы письма вели на встроенную страницу аккаунта сервера (подтверждение email,
новый пароль по коду, «Это не я» для писем о новых устройствах), добавьте в файл
настроек `CC_WEB_ACCOUNT=true` и `CC_PUBLIC_URL=https://<CC_DOMAIN>` — нужен
образ сервера, в котором эта страница уже есть. Страница статическая, работает
только с публичными эндпоинтами по коду из письма, без входа и без доступа к
хранилищу; код передаётся во фрагменте URL и не попадает в журналы.
В клиент вводится `CC_API_ORIGIN`, а не `CC_PUBLIC_URL`.

Если у вас уже есть HTTPS reverse proxy на этом хосте, уберите `--profile https`
из функции и настройте proxy на `http://127.0.0.1:8080`. Он должен перезаписывать
недоверенный `X-Forwarded-For`, передавать WebSocket `/v1/events/ws`, принимать
тела до 16 MiB и не менять path, query или body подписанных запросов.
Пример [Caddy reverse_proxy](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy)
делает это без `handle_path` и rewrite. Пример предполагает один доверенный proxy;
не открывайте API-порт наружу. При конфликте локального 8080 измените `CC_HTTP_PORT`
в приватном файле и соответствующий upstream своего proxy.

### Проверьте и подключите клиент

```sh
curl --fail --silent --show-error "$CC_API_ORIGIN/healthz"
curl --fail --silent --show-error "$CC_API_ORIGIN/readyz"
curl --fail --silent --show-error "$CC_API_ORIGIN/v1/meta" | python3 -m json.tool
```

Ожидаются `ok`, `ready`, `server_version`, равная `CC_SERVER_VERSION`, и
`protocol_version` этого выпуска (например, `1.11` у сервера 0.2.2).
Проверяйте HTTPS без `curl -k`, в том числе с другой машины. В клиенте создайте
профиль с `https://sync.example.org` **без `/v1`**. Зарегистрируйтесь, проверьте
доставку письма и подтвердите код через API, как описано в разделе 6 ниже.
При отключённом SMTP оператор после проверки владельца адреса выполняет:

```sh
cc_compose exec -T server /usr/local/bin/consolecrypt-server \
  admin verify-email --email user@example.org
```

Проверьте синхронизацию тестового хоста между двумя доверенными устройствами.
Для закрытия регистрации измените `CC_REGISTRATION_OPEN=false` в `server.env`
и выполните `cc_compose up -d --wait --wait-timeout 180 server`.

Флаги sharing по умолчанию выключены. Если администратор отдельно решил
включить совместный доступ и проверил совместимость клиентов, он изменяет
`CC_OBJECT_SHARING_ENABLED`, `CC_SHARED_GROUPS_ENABLED`, `CC_SHARED_SECRETS_ENABLED`,
`CC_SHARED_KUBE_CONTEXTS_ENABLED`, `CC_SHARED_DB_CONNECTIONS_ENABLED`,
`CC_SHARED_NOTES_ENABLED` и `CC_SHARING_OWNER_ONLINE_ENROLLMENT_ENABLED` в том же приватном файле на `true`,
затем пересоздаёт только сервис `server` той же командой. Подписи запросов
остаются обязательными. Основной флаг обязателен для остальных расширений.
Возможности проверяются авторизованным запросом `/v1/shares/capabilities`,
а не через `/v1/meta`; ограничения изложены в [SHARING.md](SHARING.md).

### Сохранность данных и резервные копии

Имя Compose-проекта — `consolecrypt-selfhost`; его PostgreSQL volume —
`consolecrypt-selfhost_pgdata`. Сохраните имя проекта и приватный файл:
другой `--project-name` создаст другую базу. `cc_compose down` сохраняет volumes,
но останавливает сервис; `cc_compose up -d --wait --wait-timeout 180` запускает
его с прежними данными. **Не используйте `down -v` и `docker volume prune`**
для обновления или обычного перезапуска. После первого создания базы изменение
паролей в `server.env` само по себе не меняет роли PostgreSQL.

Снимок PostgreSQL создаётся без установки `pg_dump` на хост:

```sh
umask 077
CC_BACKUP_DIR="$CC_INSTALL_DIR/backups"
mkdir -p "$CC_BACKUP_DIR"
chmod 700 "$CC_BACKUP_DIR"
CC_BACKUP_FILE="$CC_BACKUP_DIR/consolecrypt-$(date -u +%Y%m%dT%H%M%SZ).dump"
cc_compose exec -T postgres pg_dump -U postgres -d consolecrypt \
  --format=custom --no-owner --no-acl > "$CC_BACKUP_FILE"
chmod 600 "$CC_BACKUP_FILE"
cc_compose exec -T postgres pg_restore --list \
  < "$CC_BACKUP_FILE" > "$CC_BACKUP_FILE.list"
```

Пароль не попадает в argv: команда выполняется через локальный Unix socket
в контейнере PostgreSQL. Перенесите копию в зашифрованное хранилище вне этого
узла. Отдельно сохраните `server.env`, версию Compose-файлов и Caddy volumes.
Резервная копия содержит чувствительные метаданные учётных записей, хотя
содержимое хранилищ зашифровано. Список архива не заменяет пробное восстановление.

Для проверки создайте **отдельную пустую БД**, не подключённую к рабочим клиентам.
Следующие команды остановятся, если имя уже занято; для повторного теста
выберите другое имя и используйте его в обеих командах:

```sh
cc_compose exec -T postgres createdb -U postgres -O consolecrypt consolecrypt_restore_check &&
  cc_compose exec -T postgres pg_restore -U postgres --role=consolecrypt \
    -d consolecrypt_restore_check --exit-on-error --no-owner --no-acl < "$CC_BACKUP_FILE"
```

Сверьте таблицы, миграции, число записей и `sharing_instance.instance_id`,
затем проверьте запуск того же образа с копией в изолированном окружении.
Для полного аварийного восстановления закрывают клиентский доступ, поднимают
пустую PostgreSQL с сохранёнными настройками, восстанавливают всю базу до
старта API и проверяют её. После восстановления личных хранилищ и **до**
возврата клиентского доступа выполните с восстановленной базой:

```sh
cc_compose run --rm --no-deps server admin rotate-epoch --all
```

Это не заменяет восстановление доверия общих элементов: у sharing отдельные
контрольные точки. Сохраняйте UUID экземпляра сервера из полной копии базы;
подробности приведены в разделе 7 ниже.

### Обновление и проверка примера

Сначала сделайте и проверьте резервную копию. Сохраните прежние Compose-файлы,
`server.env` и прежнее значение `CC_SERVER_VERSION`. Прочитайте
[примечания к выпуску](https://github.com/evsikovas/consolecrypt-server/releases):
новые миграции, флаги и значения по умолчанию. Обновите исходники примера
(`git pull` в каталоге клона), затем в приватном `server.env` поменяйте
`CC_SERVER_VERSION` на новую версию (или `CC_SERVER_IMAGE` — на её digest).
Строку `CC_SOURCE_CODE_URL`, если её записал генератор прежних версий, удалите:
образ сам сообщает свои исходники. Затем:

```sh
cc_compose config --quiet
cc_compose pull server
cc_compose up -d --wait --wait-timeout 180 server
curl --fail --silent --show-error "$CC_API_ORIGIN/readyz"
curl --fail --silent --show-error "$CC_API_ORIGIN/v1/meta"
```

Свои настройки (enterprise-вход, лимиты, общие заметки и т. п.) держите не в
`compose.yaml` из исходников, а в приватном `compose.override.yaml` рядом с
`server.env`. Явный `-f` отключает автоматический поиск override-файла, поэтому
подключите его в функции `cc_compose` вторым `-f`:

```sh
cc_compose() {
  docker compose --env-file "$CC_INSTALL_DIR/server.env" \
    -f "$CC_COMPOSE_FILE" -f "$CC_INSTALL_DIR/compose.override.yaml" \
    --profile https "$@"
}
```

Пути внутри override-файла указывайте абсолютными: относительные пути Compose
отсчитывает от каталога первого файла, то есть от исходников.

Не меняйте пароли, имя проекта или существующий volume. Проверьте SMTP и
синхронизацию двух устройств. Миграции встроены в образ; смена образа назад
**не откатывает схему**. Для заранее проверенного совместимого rollback можно
указать `CC_RUN_MIGRATIONS=false`, но это не доказывает совместимость старого
бинарного файла с новой схемой. Не меняйте major PostgreSQL простой сменой тега.
Образы PostgreSQL и Caddy закреплены по major (`16-alpine`, `2-alpine`): их
обновления также планируйте отдельно с резервной копией и проверкой.

Разработчик или оператор может повторить smoke-тест примера на отдельной
машине с Docker. Он создаёт только уникальный временный Compose-проект,
использует случайные loopback-порты и удаляет только свои контейнеры и volumes:

```sh
export CC_SERVER_VERSION=0.2.12   # версия примера (server/deploy/docker/.env.example)
docker pull "ghcr.io/evsikovas/consolecrypt-server:$CC_SERVER_VERSION"
docker pull postgres:16-alpine
docker pull caddy:2-alpine
python3 server/deploy/docker/verify.py
```

Для проверки другого образа (например, собранного локально) передайте
`--image <образ> --server-version <версия>`.

Тест проверяет API, HTTPS с временным локальным CA (без отключения проверки
сертификата), PostgreSQL role, backup/restore и сохранность после `down/up`.
Он не проверяет ваш DNS, выдачу публичного сертификата ACME и доставку вашей
SMTP-почты — эти проверки нужно выполнить для собственной установки.

## Kubernetes: Helm

## 1. Подготовьте окружение и версию

Потребуются Kubernetes 1.25 или новее, `kubectl`, Helm 3 или 4, Python 3,
домен с DNS-записью на ingress-контроллер и действующий HTTPS-сертификат.
Пример рассчитан на Traefik и уже настроенный cert-manager с
`ClusterIssuer/letsencrypt`. Chart не устанавливает эти компоненты.

Получите chart из `main`. Его `appVersion` — текущий выпуск сервера, он же тег
образа по умолчанию; версия самого chart независима от версии сервера.
Образы собираются для `linux/amd64` и `linux/arm64`, база — PostgreSQL 16.

```sh
git clone --branch main --single-branch https://github.com/evsikovas/consolecrypt-server.git
cd consolecrypt-server
helm show chart server/helm/consolecrypt-server
export CC_SERVER_VERSION=0.2.12   # = appVersion из вывода выше
```

Для воспроизводимой установки закрепите `image.digest` из `server-image.json`
GitHub Release этой версии (см. values ниже); digest имеет приоритет над тегом.
Справочник параметров: [values.yaml](../../server/helm/consolecrypt-server/values.yaml).

Образ можно предварительно проверить Docker-командами:

```sh
docker pull "ghcr.io/evsikovas/consolecrypt-server:$CC_SERVER_VERSION"
docker run --rm --network none "ghcr.io/evsikovas/consolecrypt-server:$CC_SERVER_VERSION" --version
```

В репозитории также есть `server/docker-compose.yml`: это вариант для локальной
разработки с пересборкой исходников, PostgreSQL и записью писем в файлы.
Его настройки по умолчанию не являются готовой установкой с HTTPS и SMTP.
Для установки с готовым образом используйте Docker-раздел выше или полный
путь через Helm ниже.

## 2. Выберите кластер и приватный каталог

Откройте отдельный терминал Bash. Укажите свой kubeconfig и контекст:

```sh
set -euo pipefail
export CC_KUBECONFIG="$HOME/.kube/selfhost.yaml"
kubectl --kubeconfig "$CC_KUBECONFIG" config get-contexts
export CC_KUBE_CONTEXT="my-cluster"
export CC_INSTALL_DIR="$HOME/.config/consolecrypt-server"
export CC_API_ORIGIN="https://sync.example.org"
umask 077
mkdir -p "$CC_INSTALL_DIR"
chmod 700 "$CC_INSTALL_DIR"

cc_kubectl() {
  kubectl --kubeconfig "$CC_KUBECONFIG" --context "$CC_KUBE_CONTEXT" \
    --namespace consolecrypt "$@"
}
cc_helm() {
  helm --kubeconfig "$CC_KUBECONFIG" --kube-context "$CC_KUBE_CONTEXT" \
    --namespace consolecrypt "$@"
}

cc_kubectl get nodes
cc_kubectl create namespace consolecrypt --dry-run=client -o yaml | cc_kubectl apply -f -
```

Проверьте, что показаны узлы нужного кластера. Пароли и kubeconfig не должны
попадать в Git, аргументы команд, CI-логи или Helm values. Kubernetes Secrets
тоже требуют ограничения доступа и защиты резервных копий кластера.

## 3. PostgreSQL и Secrets

Основной вариант — отдельная PostgreSQL 16, управляемая вами, провайдером или
оператором PostgreSQL. Создайте базу `consolecrypt` и отдельного пользователя,
который владеет этой базой и может создавать таблицы и выполнять миграции.
Суперпользователь приложению не нужен. Разрешите подключение из серверных pod.

Для внешней базы используйте TLS с проверкой сертификата. URL имеет вид:

```text
postgresql://consolecrypt:URL_ENCODED_PASSWORD@db.example.org:5432/consolecrypt?sslmode=verify-full
```

Специальные символы пароля в URL нужно percent-encode. Если база использует
собственный CA, смонтируйте его сертификат в серверные pod и укажите
`sslrootcert` с путём внутри контейнера; не отключайте проверку сертификата.

Подготовьте пароль SMTP и полный URL базы. Следующий код запрашивает значения
без отображения на экране и сохраняет их без перевода строки. Он откажется
перезаписывать существующие файлы:

```sh
python3 - <<'PY'
import getpass
import os
from pathlib import Path

directory = Path(os.environ['CC_INSTALL_DIR'])
for name, prompt in [('database-url', 'Полный URL PostgreSQL: '),
                     ('smtp-password', 'Пароль SMTP: ')]:
    value = getpass.getpass(prompt)
    if not value or '\n' in value or '\r' in value:
        raise SystemExit('Требуется одно непустое значение')
    with (directory / name).open('x', encoding='utf-8') as handle:
        handle.write(value)
    (directory / name).chmod(0o600)
PY

cc_kubectl create secret generic consolecrypt-database \
  --from-file=database-url="$CC_INSTALL_DIR/database-url"
cc_kubectl create secret generic consolecrypt-smtp \
  --from-file=smtp-password="$CC_INSTALL_DIR/smtp-password"
```

Это команды первоначального создания. Если Secrets уже существуют, используйте
их имена и ключи в values, а обновление выполняйте через свой менеджер секретов.
Не создавайте новый пароль для уже существующей базы без согласованной смены
пароля в самой PostgreSQL.

### Встроенная PostgreSQL для небольшого сервера

Вместо внешней базы chart может создать один PostgreSQL pod с постоянным томом.
Это установка без репликации и автоматических резервных копий. Нужен рабочий
StorageClass; потеря единственного диска означает потерю базы без внешней копии.

Для **новой** установки подготовьте только файл `smtp-password` и выполните:

```sh
kubectl --kubeconfig "$CC_KUBECONFIG" config use-context "$CC_KUBE_CONTEXT"
python3 server/deploy/bootstrap-secrets.py \
  --kubeconfig "$CC_KUBECONFIG" \
  --smtp-password-file "$CC_INSTALL_DIR/smtp-password"
```

Этот helper использует текущий контекст указанного kubeconfig. Он создаёт
`consolecrypt-database` с ключом `password`, сохраняя существующий DB Secret,
и создаёт или обновляет `consolecrypt-smtp`. Полный URL внешней базы он
**не создаёт**. Не смешивайте два варианта: у Secrets разные ключи.

В values из следующего раздела замените блоки `database` и `postgresql` на:

```yaml
database:
  existingSecret: ""
postgresql:
  enabled: true
  auth:
    database: consolecrypt
    username: consolecrypt
    existingSecret: consolecrypt-database
    existingSecretPasswordKey: password
  persistence:
    enabled: true
    size: 8Gi
    storageClass: "" # StorageClass по умолчанию в вашем кластере
```

## 4. Настройте Helm, SMTP и HTTPS

Сохраните следующий пример как `$CC_INSTALL_DIR/values.yaml`, заменив домены,
SMTP-логин и при необходимости ingress class и issuer:

```yaml
fullnameOverride: consolecrypt
replicaCount: 1
image:
  repository: ghcr.io/evsikovas/consolecrypt-server
  # Пусто: тег = appVersion chart (текущий выпуск). Для воспроизводимости:
  # digest: sha256:<digest из server-image.json этого выпуска>
  digest: ""
  pullPolicy: IfNotPresent

database:
  existingSecret: consolecrypt-database
  existingSecretKey: database-url
postgresql:
  enabled: false

config:
  publicUrl: ""
  registrationOpen: true
  requireEmailVerification: true
  requireRequestProof: true
  eventBus: postgres
  trustProxyHeaders: "true"
  objectSharingEnabled: false
  sharedGroupsEnabled: false
  sharedSecretsEnabled: false
  sharedKubeContextsEnabled: false
  sharedDbConnectionsEnabled: false
  sharedNotesEnabled: false
  sharingOwnerOnlineEnrollmentEnabled: false
  deviceProtection:
    enabled: false
  rateLimit:
    mode: observe          # через неделю наблюдения — enforce
  quotas:
    maxDevicesPerAccount: 20
    maxVaultObjects: 100000

mail:
  transport: smtp
  from: "ConsoleCrypt <no-reply@example.org>"
  smtp:
    host: smtp.example.org
    port: 587
    tls: starttls
    username: mailer@example.org
    existingSecret: consolecrypt-smtp
    existingSecretPasswordKey: smtp-password

migrations:
  runAtStartup: true
  job:
    enabled: false

ingress:
  enabled: true
  className: traefik
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt
    traefik.ingress.kubernetes.io/router.entrypoints: websecure
    traefik.ingress.kubernetes.io/router.tls: "true"
  hosts:
    - host: sync.example.org
      paths:
        - {path: /v1, pathType: Prefix}
        - {path: /healthz, pathType: Exact}
        - {path: /readyz, pathType: Exact}
  tls:
    - secretName: consolecrypt-tls
      hosts: [sync.example.org]
```

`publicUrl` здесь намеренно пуст: почтовое подтверждение использует код,
дальнейшие действия описаны ниже. Это поле не задаёт адрес прослушивания
или адрес, который нужно вводить в клиенте.

SMTP должен разрешать выбранный адрес отправителя. Для порта 465 задайте
`tls: tls`; для 587 — `tls: starttls`. Проверьте DNS-настройки отправителя
и доступ pod к SMTP-серверу. Режим `file` оставьте для локальных тестов.

Ingress должен передавать WebSocket `/v1/events/ws`, разрешать тело запроса
не меньше 16 MiB и сохранять путь, query и тело запросов без изменений:
они входят в подпись устройства. `trustProxyHeaders: "true"` подходит, когда
перед API стоит один доверенный proxy, корректно формирующий `X-Forwarded-For`,
а прямой доступ к порту API закрыт. Метрики на 9090 доступны только внутри
сети; этот порт не включён в Ingress.

Если TLS Secret выдаётся другим способом, уберите аннотацию cert-manager
и укажите существующий Secret. Если registry закрыт, создайте в этом namespace
`imagePullSecret` с правом только чтения и добавьте `imagePullSecrets` в values.
Краткоживущий токен задания CI для постоянного запуска pod не подходит.

## 5. Установите сервер

Сначала проверьте значения и результирующие ресурсы:

```sh
chmod 600 "$CC_INSTALL_DIR/values.yaml"
helm lint server/helm/consolecrypt-server -f "$CC_INSTALL_DIR/values.yaml"
helm template consolecrypt server/helm/consolecrypt-server \
  --namespace consolecrypt -f "$CC_INSTALL_DIR/values.yaml" \
  > "$CC_INSTALL_DIR/rendered.yaml"
```

Проверьте digest, домен, имена Secrets и наличие постоянного тома, если выбрана
встроенная база. В приведённых вариантах пароли берутся из существующих Secrets
и не записываются в Helm values или сгенерированный манифест.

```sh
cc_helm upgrade --install consolecrypt server/helm/consolecrypt-server \
  -f "$CC_INSTALL_DIR/values.yaml" --history-max 10 --wait --timeout 10m
cc_kubectl rollout status deployment/consolecrypt --timeout=180s
cc_kubectl get pods,service,ingress
```

Сервер подключится к базе, применит встроенные миграции и начнёт принимать
HTTP-запросы на внутреннем порту 8080. TLS завершается на Ingress.
Автоматический откат при ошибке включается разными параметрами:
[Helm 3](https://github.com/helm/helm-www/blob/main/versioned_docs/version-3/helm/helm_upgrade.md) —
`--atomic`, [Helm 4](https://helm.sh/docs/helm/helm_upgrade/) —
`--rollback-on-failure`. Используйте его при обновлении
только после проверки совместимости предыдущей версии с новой схемой базы;
миграции такой откат не отменяет.

## 6. Проверьте доступность и подключите клиент

```sh
curl --fail --silent --show-error "$CC_API_ORIGIN/healthz"
curl --fail --silent --show-error "$CC_API_ORIGIN/readyz"
curl --fail --silent --show-error "$CC_API_ORIGIN/v1/meta" | python3 -m json.tool
```

Ожидаются HTTP 200, ответы `ok`, `ready` и JSON с `server_version`, равной
`appVersion` chart (или версии закреплённого digest), `protocol_version` этого
выпуска и `source_code_url` исходников сборки. Readiness проверяет
соединение с базой; успешный ответ ещё не подтверждает доставку почты или
синхронизацию. Не используйте `curl -k`: клиенту нужен доверенный сертификат.

В ConsoleCrypt создайте профиль с сервером `https://sync.example.org`,
**без `/v1`**, и зарегистрируйтесь. Если требуется подтверждение email,
дождитесь письма и подтвердите его код, затем повторите вход или настройку
профиля. Учётная запись действует на выбранном сервере.

Текущий desktop-клиент может запросить письмо сброса пароля, но отдельные
формы ввода почтового кода в нём ещё не предоставлены. До их появления
подтверждение email и завершение сброса выполняются через API. Следующий
скрипт запрашивает код и новый пароль без отображения и не сохраняет их.
В файл записывается только сам код скрипта:

```sh
cat > "$CC_INSTALL_DIR/account-code.py" <<'PY'
import getpass
import json
import os
import urllib.error
import urllib.parse
import urllib.request

origin = os.environ['CC_API_ORIGIN'].rstrip('/')
url = urllib.parse.urlsplit(origin)
if url.scheme != 'https' or not url.netloc or url.path or url.query or url.fragment or url.username:
    raise SystemExit('CC_API_ORIGIN должен быть базовым HTTPS-адресом вашего сервера')
action = input('Действие: verify (email) или reset (пароль): ').strip()
if action not in ('verify', 'reset'):
    raise SystemExit('Неизвестное действие')
body = {'token': getpass.getpass('Код из соответствующего письма: ')}
path = '/v1/auth/email/verify'
if action == 'reset':
    password = getpass.getpass('Новый пароль учётной записи (не менее 12 символов): ')
    if len(password) < 12 or password != getpass.getpass('Повторите новый пароль: '):
        raise SystemExit('Пароль слишком короткий или значения не совпадают')
    body['new_password'] = password
    path = '/v1/auth/password/reset'
request = urllib.request.Request(origin + path, data=json.dumps(body).encode(),
    headers={'Content-Type': 'application/json', 'x-cc-protocol-version': '1.5'}, method='POST')
try:
    with urllib.request.urlopen(request, timeout=30) as response:
        print('Готово' if response.status == 204 else 'HTTP ' + str(response.status))
except urllib.error.HTTPError as error:
    raise SystemExit('Операция отклонена: HTTP ' + str(error.code)) from None
PY
chmod 600 "$CC_INSTALL_DIR/account-code.py"
python3 "$CC_INSTALL_DIR/account-code.py"
```

Код подтверждения и код сброса пароля — разные одноразовые коды. Сброс
пароля учётной записи завершает её сеансы и не расшифровывает хранилище.
Для частной установки без SMTP можно выбрать `mail.transport: disabled`;
администратор подтверждает адрес командой `admin verify-email` только после
самостоятельной проверки владельца адреса:

```sh
cc_kubectl exec deployment/consolecrypt -- \
  /usr/local/bin/consolecrypt-server admin verify-email --email user@example.org
```

После входа проверьте полный цикл: создайте тестовый хост без настоящих
секретов, подключите второе устройство, сверьте код доверия на обоих
устройствах, одобрите его и убедитесь, что изменения синхронизируются.
Проверьте также получение SMTP-письма. После создания нужных учётных записей
можно закрыть регистрацию через `config.registrationOpen: false` и повторить
`cc_helm upgrade` с полным приватным values-файлом.

Все возможности совместного доступа в примере выключены.
Их включение — отдельное решение администратора после проверки совместимых
клиентов. Для обычной синхронизации своих устройств они не нужны.

### Необязательно: включить совместный доступ

Если вы решили разрешить совместный доступ на своём сервере, сначала
проверьте совместимые клиенты, подтверждение email и доверие устройствам.
В существующем блоке `config` своего приватного values-файла измените:

```yaml
config:
  requireRequestProof: true
  objectSharingEnabled: true
  sharedGroupsEnabled: true
  sharedSecretsEnabled: true
  sharedKubeContextsEnabled: true
  sharedDbConnectionsEnabled: true
  sharedNotesEnabled: true
  sharingOwnerOnlineEnrollmentEnabled: true
```

`objectSharingEnabled` включает основной механизм; остальные флаги отдельно
разрешают общие группы, отдельные секреты, подключения Kubernetes и баз данных,
общие заметки и добавление новых собственных устройств получателя при участии
владельца. Расширения требуют основной
функции и обязательных подписей запросов. Включайте только нужные возможности;
не заменяйте этим фрагментом весь values-файл.

Ограничения прав, проверка кодов и отзыв описаны в [SHARING.md](SHARING.md).
Примените полный обновлённый файл:

```sh
cc_helm upgrade consolecrypt server/helm/consolecrypt-server \
  -f "$CC_INSTALL_DIR/values.yaml" --history-max 10 --wait --timeout 10m
```

Повторно проверьте readiness и обмен тестовым элементом между двумя
подтверждёнными учётными записями. Возможности доступны авторизованному клиенту
через `/v1/shares/capabilities`; одного `/v1/meta` для такой проверки недостаточно.

## 7. Резервные копии и восстановление

Все постоянные данные сервера находятся в PostgreSQL. Делайте регулярный
[pg_dump](https://www.postgresql.org/docs/16/app-pgdump.html) и храните
зашифрованные копии вне узла с базой. Отдельно сохраните
приватные настройки и секреты. Копия содержит чувствительные метаданные
учётных записей, даже несмотря на шифрование содержимого хранилищ.

Для внешней базы используйте инструменты PostgreSQL 16, файл подключений
`$CC_INSTALL_DIR/pg_service.conf` с секцией `[consolecrypt]` и файл паролей
`$CC_INSTALL_DIR/pgpass` с правами 0600. В service-файле задайте `host`, `port`,
`dbname`, `user`, `sslmode=verify-full` и при необходимости `sslrootcert`.
Пароль хранится в pgpass, а не в аргументах команды.
Форматы описаны в документации [service-файла](https://www.postgresql.org/docs/16/libpq-pgservice.html)
и [файла паролей](https://www.postgresql.org/docs/16/libpq-pgpass.html).

```sh
export PGSERVICEFILE="$CC_INSTALL_DIR/pg_service.conf"
export PGPASSFILE="$CC_INSTALL_DIR/pgpass"
chmod 600 "$PGSERVICEFILE" "$PGPASSFILE"
CC_BACKUP_FILE="$CC_INSTALL_DIR/consolecrypt-$(date -u +%Y%m%dT%H%M%SZ).dump"
pg_dump --dbname='service=consolecrypt' --format=custom --no-owner --no-acl \
  --file="$CC_BACKUP_FILE"
pg_restore --list "$CC_BACKUP_FILE" > "$CC_BACKUP_FILE.list"
```

Для встроенной базы вместо `pg_dump` на рабочем компьютере выполните:

```sh
CC_BACKUP_FILE="$CC_INSTALL_DIR/consolecrypt-$(date -u +%Y%m%dT%H%M%SZ).dump"
cc_kubectl exec statefulset/consolecrypt-postgresql -- \
  pg_dump -U consolecrypt -d consolecrypt --format=custom --no-owner --no-acl \
  > "$CC_BACKUP_FILE"
pg_restore --list "$CC_BACKUP_FILE" > "$CC_BACKUP_FILE.list"
```

Проверка списка архива не заменяет восстановления. Регулярно создавайте
**отдельную пустую проверочную базу** с отдельным пользователем и service-записью
`consolecrypt-restore-check`, затем выполняйте:

```sh
pg_restore --dbname='service=consolecrypt-restore-check' \
  --exit-on-error --no-owner --no-acl "$CC_BACKUP_FILE"
```

Сверьте таблицы, миграции, число записей и запуск той же версии сервера
в изолированном окружении. Не подключайте проверочную копию к рабочим клиентам.
Для восстановления после аварии сначала закройте клиентский доступ, восстановите
полную базу и сохранённые настройки, подключите сервер к восстановленной базе.
Перед возвратом клиентского доступа выполните:

```sh
cc_kubectl exec deployment/consolecrypt -- \
  /usr/local/bin/consolecrypt-server admin rotate-epoch --all
```

Это меняет эпохи личных хранилищ, чтобы клиенты обнаружили откат. Если до аварии
использовался совместный доступ, учитывайте его отдельные контрольные точки:
`rotate-epoch` не сбрасывает доверие общих элементов и не заменяет их процедуру
восстановления. Полная копия базы должна сохранять UUID экземпляра сервера.

## 8. Обновление

1. Сохраните предыдущие chart, values и версию (или digest); сделайте копию
   PostgreSQL и проверьте возможность восстановления.
2. Изучите примечания к выпуску, миграции новой версии и совместимость отката.
   Обновите исходники chart (`git pull`): его `appVersion` — новая версия
   сервера. Если вы закрепляли `image.digest`, замените его digest новой
   версии; `sourceCodeUrl` оставьте пустым (кроме изменённой сборки).
3. Выполните `helm lint` и `helm template` с полным приватным values-файлом.
   Не меняйте DB Secret, имя базы, имя релиза или существующие PVC.
4. Выполните ту же команду `cc_helm upgrade --install`, затем проверьте
   `/readyz`, `/v1/meta`, SMTP и синхронизацию двух устройств.

Миграции встроены в бинарный файл и выполняются при старте. Выполненные SQL-файлы
не редактируют. Helm rollback меняет ресурсы приложения, но **не откатывает базу**.
Старый бинарный файл SQLx может отказаться запускаться при наличии более новых
миграций. Для заранее проверенного совместимого образа отката задают
`migrations.runAtStartup: false` и `migrations.job.enabled: false`; само по себе
отключение миграций не доказывает совместимость со схемой.

Не выполняйте `helm uninstall`, не удаляйте PVC или Secrets ради обновления
и не меняйте PostgreSQL 16 на другой major простой заменой тега. Смена major
PostgreSQL требует отдельного плана переноса данных.

Все параметры запуска: [CONFIGURATION.md](CONFIGURATION.md) (пример файла окружения —
[server/.env.example](../../server/.env.example)).

### Общие подключения Kubernetes

`CC_SHARED_KUBE_CONTEXTS_ENABLED=true` разрешает обмен зашифрованными
подключениями Kubernetes при включённом `CC_OBJECT_SHARING_ENABLED`. Клиент
проверяет `supports_kube_contexts` в подписанном запросе к `/v1/shares/capabilities`
и явно запрашивает `include_kube_contexts=true` при чтении списка. Старые клиенты
продолжают получать прежние типы объектов. Сервер проверяет подписи, права
устройств и версии; адрес кластера, сертификаты и учётные данные находятся
в зашифрованном содержимом. Сервер не читает kubeconfig и не подключается к API
Kubernetes. Отключение флага скрывает общий объект, сохраняя его шифротекст.

### Общие подключения к базам данных

Начиная с сервера 0.1.15 (протокол 1.6), отдельный флаг
`CC_SHARED_DB_CONNECTIONS_ENABLED=true` разрешает обмен зашифрованными
подключениями к базам данных. В Helm используется `config.sharedDbConnectionsEnabled`.
Основной `CC_OBJECT_SHARING_ENABLED` и строгая проверка подписей запросов
обязательны. Возможность объявляется как `supports_db_connections`; только
клиент с явным `include_db_connections=true` получает новый тип `db_connection`
в списке общего доступа. Старые клиенты не получают неизвестный им тип.

Сервер хранит непрозрачный шифротекст и проверяет подписи, состав участников
и ревизии. Он не подключается к PostgreSQL, MySQL, ClickHouse, Redis или MongoDB
пользователя и не выполняет запросы к ним. Выключение флага скрывает общие
подключения, не удаляя их зашифрованное содержимое. Формат хранилища сервера
не меняется; миграция базы для этого расширения не нужна.

### Общие заметки

Начиная с сервера 0.2.0 (протокол 1.9), флаг `CC_SHARED_NOTES_ENABLED=true`
(в Helm — `config.sharedNotesEnabled`) разрешает
участникам общего объекта (хоста, базы данных, контекста Kubernetes) вести общие
заметки к нему. Требует `CC_OBJECT_SHARING_ENABLED` и строгой проверки подписей
запросов; объявляется как `supports_notes_v1` в `/v1/shares/capabilities`.

Сервер хранит только шифротекст. Ключ заметок каждой эпохи доступа создаёт
устройство владельца, оборачивает его на устройства участников и подписывает;
каждую заметку подписывает устройство автора. Сервер проверяет членство,
авторство, эпоху и подписи. Писать могут все участники, править — только свои
заметки, удалять — автор или владелец. Лимиты: 500 заметок на объект, до 288 KiB
шифротекста на заметку. Нужна миграция `0010_share_notes`; выключение флага
скрывает заметки, не удаляя их.

### Защита от входа с нового устройства

Начиная с сервера 0.1.16 (протокол 1.7), флаг `CC_DEVICE_PROTECTION_ENABLED=true`
(в Helm — `config.deviceProtection.enabled`) защищает аккаунт от того, кто узнал
только пароль аккаунта или получил доступ к почте:

- о каждом новом устройстве владелец получает письмо со ссылкой «Это не я»
  (`CC_PUBLIC_URL/account#action=deny-device&token=…`; страницу обслуживает ваш
  сайт или сам сервер с `CC_WEB_ACCOUNT=true`), а доверенные устройства —
  событие `device_registered`. Ссылка одноразовая, живёт 7 дней и отзывает только
  это устройство, и только пока оно не открыло хранилище;
- новое устройство первые `CC_DEVICE_QUARANTINE_DAYS` дней (по умолчанию 14)
  не может отзывать доверенные устройства (`403 device_in_quarantine`),
  «выход из всех сессий» и смена пароля с него не завершают сессии доверенных
  устройств. Одобрение с доверенного устройства вне карантина снимает карантин
  раньше; разблокировка хранилища паролем хранилища — нет. Устройство, которым
  зарегистрирован аккаунт, в карантин не попадает;
- материал для разблокировки хранилища (password/recovery envelope) для
  неподтверждённых устройств ограничен: 5 в час и 20 в сутки на аккаунт и 3 в час
  на устройство (`CC_ENVELOPE_LIMIT_ACCOUNT_PER_HOUR`,
  `CC_ENVELOPE_LIMIT_ACCOUNT_PER_DAY`, `CC_ENVELOPE_LIMIT_DEVICE_PER_HOUR`, 0 —
  без ограничения). Счётчики хранятся в PostgreSQL и одинаково работают на всех
  репликах. Повторная выдача того же хранилища тому же устройству в течение часа
  не считается. При превышении — `429 envelope_rate_limited` и одно письмо в сутки;
- сброс пароля аккаунта отзывает устройства, которые ни разу не открывали
  хранилище, и все прочие ожидающие коды сброса и подтверждения почты.

`CC_NEW_DEVICE_MAIL_ENABLED` (по умолчанию `true`) отдельно отключает письма о
новых устройствах, `CC_NEW_DEVICE_MAIL_PER_HOUR` (10) ограничивает их число в час:
остальные входы этого часа сводятся в одно письмо. Возможность объявляется в
`/v1/meta` как `capabilities.device_protection`; клиенты протокола 1.6 и старше
продолжают работать и показывают новые ошибки как общие.

Порядок включения: обновите сервер (миграция `0008` добавляет
`devices.first_trusted_at` и заполняет его по существующим envelope), выложите
страницу аккаунта, которая обрабатывает `#action=deny-device`, затем установите
флаг и пересоздайте сервис `server`. Без SMTP ссылки «Это не я» не отправляются,
остальная защита работает.

### Enterprise-режим: вход через IdP или Active Directory

Начиная с сервера 0.2.0 (протокол 1.9) `CC_AUTH_MODE=enterprise` (в Helm —
блок `auth:`) переводит сервер на вход только через корпоративный источник
учётных записей: IdP по OIDC (Entra ID, AD FS, Keycloak, Google Workspace, Okta,
любой OIDC) или Active Directory / LDAP. Регистрация, вход и сброс по паролю
аккаунта выключаются, существующие аккаунты привязываются при первом входе,
отключённые в IdP/AD сотрудники теряют доступ к синхронизации в течение
`CC_AUTH_RECHECK_MINUTES`. Шифрование хранилищ не меняется: ни IdP, ни AD, ни
сервер не получают ничего, чем можно открыть данные. По умолчанию режим
`standard`, и сервер ведёт себя как раньше.

Настройка, рецепты для Entra ID, AD FS 2016+, Keycloak, Google Workspace, Okta и
AD по LDAPS, команды аварийного доступа и защита учёток AD от блокировки — в
[ENTERPRISE.md](ENTERPRISE.md).

### Команды

Начиная с сервера 0.2.1 (протокол 1.10) аккаунты могут вести **общие хранилища
команд** (`CC_TEAMS_ENABLED`, по умолчанию включено; объявляется в `/v1/meta`
как `capabilities.teams`). Участник получает ключ хранилища через конверт,
запечатанный на его ключ участника команды; сервер ничего не расшифровывает.
Состав команды — подписанный журнал с цепочкой хэшей: сервер проверяет порядок,
подписи и права автора, клиенты проверяют весь журнал сами.

- Роли: владелец, администратор, редактор, наблюдатель. Наблюдатель не может
  отправлять изменения (`403`, `details.reason = "team_role"`).
- Приглашения по почте: ответ всегда `202` (сервер не раскрывает, есть ли
  аккаунт), не больше 20 в час на команду, срок 7 дней. Приглашённый сверяет код
  участника с пригласившим. Без SMTP приглашённый видит приглашение в приложении.
- Удаление участника отзывает его доступ и требует смены ключа хранилища.
- Лимиты: `CC_MAX_TEAMS_PER_ACCOUNT` (50 команд на аккаунт) и
  `CC_MAX_TEAM_MEMBERS` (200 участников). В Helm эти ключи задаются через
  `extraEnv`.
- Работает в обоих режимах входа. Нужна миграция `0012_teams`; старые клиенты
  команд не видят (`/v1/vaults` отдаёт только личные хранилища).

Чтобы выключить команды, задайте `CC_TEAMS_ENABLED=false` (в Docker — в
`server.env`, в Helm — `extraEnv`): маршруты `/v1/teams/*` ответят `404`,
данные команд сохранятся.

### Квоты и лимиты запросов

Начиная с сервера 0.2.2 (протокол 1.11) один аккаунт или устройство не может
исчерпать ресурсы сервера: строки базы, место, CPU, почту или чужие лимиты.

**Квоты** (`CC_QUOTAS_V2_ENABLED`, по умолчанию `true`; `false` возвращает
поведение 0.2.1):

| Ключ | По умолчанию | Ответ при превышении |
|---|---|---|
| `CC_MAX_VAULT_BYTES` | 1 GiB | `413`, `details.reason = "vault_quota"`: шифротекст плюс надгробия |
| `CC_TOMBSTONE_COST_BYTES` | 256 | столько байт квоты стоит каждое надгробие (удалённый объект) |
| `CC_MAX_VAULT_OBJECTS` | 100 000 | `413`, `details.reason = "object_limit"`: живые объекты и надгробия |
| `CC_MAX_DEVICES_PER_ACCOUNT` | 20 (не больше 64) | вход с нового устройства — `403`, `details.reason = "device_limit"` |
| `CC_NEW_DEVICES_PER_ACCOUNT_PER_DAY` | 10 (0 — без ограничения) | `403`, `details.reason = "device_daily_limit"`, `details.until` |

Удаление живого объекта принимается всегда, даже сверх квоты. Удаление объекта,
которого на сервере никогда не было, больше не создаёт надгробие. Для предела
устройств считаются неотозванные устройства: отзовите неиспользуемое на другом
устройстве — и вход пройдёт. Уже известные устройства входят как обычно.
Миграция `0013_quotas_limits` один раз пересчитывает число объектов и надгробий
каждого хранилища (на больших базах это может занять время при старте).

**Лимиты запросов** хранятся в PostgreSQL (token bucket, время базы) и одинаково
действуют на любом числе реплик. При превышении — `429 rate_limited` с
заголовком `Retry-After` и `details.limit`; клиент сам повторяет запрос позже.
Чтения (pull, списки) ограничены только щедрым лимитом в памяти каждой реплики
(`CC_RATE_LIMIT_READ_PER_DEVICE_PER_MINUTE`, 1200).

`CC_RATE_LIMIT_MODE`:

- `observe` (по умолчанию в 0.2.2) — запросы не отклоняются, превышения только
  считаются в метрике `cc_rate_limit_observed_total{limiter}` и в журнале аудита
  (`limit_exceeded`, не чаще раза в час на аккаунт и лимит);
- `enforce` — превышения отклоняются с `429`.

Порядок включения: обновите сервер, неделю понаблюдайте за
`cc_rate_limit_observed_total`, при необходимости поднимите пороги, затем
задайте `enforce`. Лимиты входа и восстановления действуют в обоих режимах.
`CC_RATE_LIMIT_ENABLED=false` выключает все лимиты запросов, но не квоты.

Каждый лимит настраивается ключами `CC_LIMIT_<ИМЯ>_RATE` (`N` в естественном
периоде лимита или `N/min`, `N/hour`, `N/day`; `0` — без ограничения),
`_BURST` (ёмкость, по умолчанию — один период), `_PER_HOUR` и `_PER_DAY`
(дополнительные потолки). Например, `CC_LIMIT_PUSH_ACCOUNT_RATE=600/min`. В Helm —
`config.rateLimit.limits: {push_account: {rate: "600/min", burst: 600}}`.

| Имя | Что ограничено | По умолчанию |
|---|---|---|
| `push_device` | отправка изменений, на устройство | 120/мин, всплеск 60 |
| `push_account` | отправка изменений, на аккаунт | 300/мин |
| `mutations_account` | число изменений в отправках, на аккаунт | 50 000/час |
| `unknown_delete_account` | удаление объектов, которых не было на сервере | 1000/сутки |
| `share_write_account` | создание общих объектов | 60/час, всплеск 20 |
| `share_revision_account` | ревизии общих объектов, смена доступа, общие заметки | 600/час |
| `recipient_lookup_account` | поиск получателя по почте | 30/мин и 300/сутки |
| `enrollment_account` | добавление собственных устройств получателя | 30/час |
| `trust_request_device` / `trust_request_account` | запросы доверия устройства | 10/час на устройство, 30/сутки на аккаунт |
| `verification_account` | сверка ключей: объявление одобряющего устройства, подписанные отпечатки ключа хранилища | 20/час |
| `account_security` | смена пароля, перевыпуск комплекта восстановления, замена конверта | 10/час |
| `ws_connect_account` | новые WebSocket-подключения | 60/мин |
| `auth_ip` | публичные запросы входа, регистрации и восстановления с одного адреса | 30/мин |
| `login_email` | **неудачные** входы на почту из одной сети (/24 IPv4, /64 IPv6) | 10/мин и 50/час |
| `login_email_total` | неудачные входы на почту из всех сетей | 200/час |
| `recovery_email` | запросы сброса пароля на почту из одной сети | 5/час |
| `recovery_email_total` | письма сброса на почту из всех сетей (ответ всегда `202`) | 20/сутки |

Прежние ключи `CC_RATE_LIMIT_AUTH_PER_IP_PER_MINUTE`,
`CC_RATE_LIMIT_LOGIN_PER_EMAIL_PER_MINUTE` и
`CC_RATE_LIMIT_RECOVERY_PER_EMAIL_PER_HOUR` продолжают задавать `auth_ip`,
`login_email` и `recovery_email`.

Чужие попытки не блокируют владельца: успешный вход лимиты почты не тратит,
а вход с **известного устройства** аккаунта (действующая подпись устройства)
не ограничивается лимитами почты вовсе — только лимитом адреса. При срабатывании
`login_email_total` владелец получает одно письмо в сутки «Много неудачных попыток
входа». Письмо сброса пароля из сети, где владелец входил за последние 90 дней,
отправляется и сверх `recovery_email_total`. Постоянной блокировки аккаунта нет.

Начиная с 0.2.5 отмена HTTP-запроса не освобождает слот Argon2, пока уже
запущенное вычисление действительно не закончится. Это сохраняет ограничение
параллельной нагрузки при разрывах соединения. Ответы discovery/token/JWKS
OIDC ограничены 512 KiB во время чтения потока, включая ответы без Content-Length;
при превышении вход отклоняется. Учитывайте этот предел при настройке IdP.

Переопределения для отдельного аккаунта (действуют без перезапуска, не позже
чем через 30 секунд):

```sh
# Docker
cc_compose exec -T server /usr/local/bin/consolecrypt-server admin limits show --email user@example.org
cc_compose exec -T server /usr/local/bin/consolecrypt-server admin limits set \
  --email user@example.org push_account_rate=600/min max_vault_objects=200000
cc_compose exec -T server /usr/local/bin/consolecrypt-server admin limits reset --email user@example.org
# Kubernetes
cc_kubectl exec deployment/consolecrypt -- /usr/local/bin/consolecrypt-server admin limits show
```

Ключи переопределений — имена лимитов с суффиксами `_rate`, `_burst`,
`_per_hour`, `_per_day` и квоты `max_vault_bytes`, `max_vault_objects`,
`max_devices_per_account`, `new_devices_per_account_per_day`. Лимиты входа
переопределить для аккаунта нельзя.

Метрики: `cc_rate_limited_total{limiter}`, `cc_rate_limit_observed_total{limiter}`,
`cc_rate_bucket_seconds` (время проверки), `cc_quota_rejected_total{reason}`,
`cc_sync_unknown_deletes_total`, `cc_tombstones_total`,
`cc_auth_known_device_bypass_total`, `cc_recovery_mail_suppressed_total`.

## Как задать любой параметр

Имена параметров везде одинаковые — переменные `CC_*` из
[CONFIGURATION.md](CONFIGURATION.md). Правила для всех способов установки:

- переменная окружения процесса важнее значения из JSON-файла, а пустая
  переменная означает «не задано» (действует значение по умолчанию);
- переменная с опечаткой в имени молча игнорируется, а неверное **значение**
  останавливает запуск с сообщением `invalid configuration: <КЛЮЧ>: …`;
- изменения применяются только после перезапуска процесса (кроме
  `admin limits set`, см. [квоты и лимиты](#квоты-и-лимиты-запросов));
- секреты enterprise-входа — только файлами (`*_FILE`), пароли базы и SMTP — через
  окружение или приватный JSON-файл.

Проверить результат можно тремя способами: строка `starting` в журнале сервера
содержит действующую конфигурацию (пароли скрыты); `/v1/meta` показывает
регистрацию, подтверждение почты, режим входа, команды и защиту устройств;
`admin limits show` и `admin auth status` показывают лимиты, квоты и вход.

### Docker Compose

Compose передаёт серверу только переменные из блока `environment:` сервиса
`server`. Файл `server.env` подставляется в `compose.yaml` (`--env-file`), но сам в
контейнер не попадает: строка `CC_LIMIT_PUSH_ACCOUNT_RATE=600/min` в
`server.env` ничего не изменит, если `compose.yaml` её не использует.

**1. Ключи, которые меняются в `server.env`.** В `compose.yaml` они записаны как
`${КЛЮЧ:-значение}`: `CC_DATABASE_PASSWORD`, `CC_RUN_MIGRATIONS`,
`CC_REGISTRATION_OPEN`, `CC_MAIL_TRANSPORT`, `CC_MAIL_FROM`, `CC_SMTP_HOST`,
`CC_SMTP_PORT`, `CC_SMTP_TLS`, `CC_SMTP_USERNAME`, `CC_SMTP_PASSWORD`,
`CC_OBJECT_SHARING_ENABLED`, `CC_SHARED_GROUPS_ENABLED`, `CC_SHARED_SECRETS_ENABLED`,
`CC_SHARED_KUBE_CONTEXTS_ENABLED`, `CC_SHARED_DB_CONNECTIONS_ENABLED`,
`CC_SHARED_NOTES_ENABLED`, `CC_SHARING_OWNER_ONLINE_ENROLLMENT_ENABLED`,
`CC_DEVICE_PROTECTION_ENABLED`, `CC_NEW_DEVICE_MAIL_ENABLED`,
`CC_DEVICE_QUARANTINE_DAYS`, `CC_TEAMS_ENABLED`, `CC_RATE_LIMIT_MODE`,
`CC_QUOTAS_V2_ENABLED`, `CC_MAX_DEVICES_PER_ACCOUNT`, `CC_MAX_VAULT_OBJECTS`.
Кроме них `server.env` содержит переменные самого Compose: `CC_SERVER_VERSION`,
`CC_SERVER_IMAGE`, `CC_DOMAIN`, `CC_HTTP_PORT`, `CC_POSTGRES_ADMIN_PASSWORD`.
Значения со знаками `$`, `#`, пробелами или кавычками записывайте в одинарных
кавычках.

**2. Все остальные ключи — в `compose.override.yaml`.** Это и ключи, которых нет в
`compose.yaml` (лимиты `CC_LIMIT_*`, `CC_MAX_VAULT_BYTES`, `CC_MAX_TEAM_MEMBERS`,
`CC_AUTH_*`, `CC_OIDC_*`, `CC_LDAP_*`, сроки хранения…), и ключи, которые
`compose.yaml` задаёт жёстко: `CC_DATABASE_URL`, `CC_DATABASE_CONNECT_TIMEOUT_SECS`,
`CC_LISTEN_ADDR`, `CC_METRICS_LISTEN`, `CC_PUBLIC_URL`,
`CC_REQUIRE_EMAIL_VERIFICATION`, `CC_REQUIRE_REQUEST_PROOF`,
`CC_TRUST_PROXY_HEADERS`, `CC_EVENT_BUS`, `CC_HSTS`, `CC_LOG_FORMAT`. Значения
`environment:` из override-файла заменяют одноимённые значения `compose.yaml`.
Файл лежит в приватном каталоге рядом с `server.env`; значения записывайте
строками в кавычках:

```yaml
# $CC_INSTALL_DIR/compose.override.yaml
services:
  server:
    environment:
      CC_MAX_VAULT_BYTES: "2147483648"
      CC_LIMIT_PUSH_ACCOUNT_RATE: "600/min"
      CC_LOG: "info,sqlx=warn"
```

Подключите его вторым `-f` (без него Compose файл из другого каталога не читает)
и используйте эту функцию для **всех** команд — обновления, `admin`, резервных
копий:

```sh
cc_compose() {
  docker compose --env-file "$CC_INSTALL_DIR/server.env" \
    -f "$CC_COMPOSE_FILE" -f "$CC_INSTALL_DIR/compose.override.yaml" \
    --profile https "$@"
}
```

Пути внутри override-файла пишите абсолютными. Можно добавить сервису и
`env_file: [/абсолютный/путь/extra.env]`, но значения из `environment:`
`compose.yaml` важнее `env_file`, поэтому ключи из списков выше всё равно задаются
в `environment:`.

**3. Файлы секретов** (только ключи `*_FILE` enterprise-входа и CA-сертификаты).
Compose без Swarm монтирует `secrets:` как обычные файлы в `/run/secrets/<имя>` с
владельцем и правами хоста. Сервер в образе работает как UID 65532 и только
читает их:

```sh
sudo chown 65532:65532 "$CC_INSTALL_DIR"/secrets/*
sudo chmod 0400 "$CC_INSTALL_DIR"/secrets/*
```

```yaml
services:
  server:
    environment:
      CC_OIDC_CLIENT_SECRET_FILE: /run/secrets/oidc-client-secret
    secrets: [oidc-client-secret]
secrets:
  oidc-client-secret:
    file: /home/admin/.config/consolecrypt-docker/secrets/oidc-client-secret
```

Вместо `secrets:` подойдёт и монтирование только для чтения:
`volumes: ["/home/admin/.config/consolecrypt-docker/secrets:/run/secrets/consolecrypt:ro"]`.
Пароли базы и SMTP остаются в `server.env`: сервер не читает их из файлов.

**4. Применить и проверить.**

```sh
cc_compose config --quiet
cc_compose up -d --wait --wait-timeout 180 server
cc_compose logs --no-log-prefix server | grep '"starting"' | tail -n 1
curl --fail --silent --show-error "$CC_API_ORIGIN/v1/meta" | python3 -m json.tool
cc_compose exec -T server /usr/local/bin/consolecrypt-server admin limits show
```

`up -d` пересоздаёт контейнер, только если его конфигурация изменилась; данные
в томах сохраняются. Не используйте `down -v`.

### docker run без Compose

Те же ключи передаются флагами `-e КЛЮЧ=значение` или файлом `--env-file`. Учтите:
`docker run --env-file` берёт значения буквально, **кавычки не снимаются**, поэтому
`server.env` от `init-config.py` (значения в кавычках) для него не подходит —
пишите значения без кавычек. Пароли удобнее держать в приватном JSON-файле,
смонтированном только для чтения:

```sh
sudo install -d -m 0750 /etc/consolecrypt
sudo install -m 0400 -o 65532 -g 65532 server.json /etc/consolecrypt/server.json
docker run -d --name consolecrypt-server --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  -p 127.0.0.1:8080:8080 \
  -v /etc/consolecrypt/server.json:/etc/consolecrypt/server.json:ro \
  -v /etc/consolecrypt/secrets:/run/secrets/consolecrypt:ro \
  -e CC_TRUST_PROXY_HEADERS=true \
  "ghcr.io/evsikovas/consolecrypt-server:$CC_SERVER_VERSION" \
  --config /etc/consolecrypt/server.json serve
```

`CC_SERVER_VERSION` — версия выпуска сервера (как в примере Docker Compose).
Образ уже задаёт `CC_LISTEN_ADDR=0.0.0.0:8080`, `CC_METRICS_LISTEN=0.0.0.0:9090`,
`CC_LOG_FORMAT=json` и `CC_SOURCE_CODE_URL`; переменные окружения контейнера
важнее JSON-файла, поэтому эти четыре ключа меняйте флагом `-e`, а не в файле.
Изменение параметров — `docker rm -f consolecrypt-server` и тот же `docker run`
(данные в PostgreSQL, контейнер их не хранит). Команды администратора:
`docker exec consolecrypt-server /usr/local/bin/consolecrypt-server --config
/etc/consolecrypt/server.json admin …`.

### Kubernetes: Helm

Chart превращает блоки values в переменные `CC_*`: несекретные — в ConfigMap,
URL базы и SMTP-пароль — в Secret или ссылки `secretKeyRef` на ваш Secret.
Соответствие каждого `CC_*` пути values дано в столбце «Helm»
[CONFIGURATION.md](CONFIGURATION.md). Пустые строки в values пропускаются — тогда
действует значение сервера по умолчанию.

| Что | Где в values |
|---|---|
| флаги, токены, квоты, лимиты, WebSocket, обслуживание, журнал | `config.*` (`config.rateLimit.limits` — `CC_LIMIT_*`) |
| enterprise-вход | `auth.*`, секреты — `auth.oidc.existingSecret` / `auth.ldap.existingSecret` |
| почта | `mail.*`, пароль — `mail.smtp.existingSecret` |
| база данных | `database.*` или `postgresql.*`, миграции — `migrations.*` |
| метрики | `metrics.enabled` (`CC_METRICS_LISTEN`) |
| ключи без пути в chart (`CC_TEAMS_ENABLED`, `CC_MAX_TEAMS_PER_ACCOUNT`, `CC_MAX_TEAM_MEMBERS`, `RUST_LOG`, `OTEL_*`, внешний `CC_DATABASE_PASSWORD`) | `extraEnv` |

```yaml
extraEnv:
  - name: CC_MAX_TEAM_MEMBERS
    value: "50"
  - name: CC_DATABASE_PASSWORD          # пароль внешней базы отдельно от URL
    valueFrom:
      secretKeyRef: {name: consolecrypt-database, key: password}
```

Переменные из `extraEnv` (раздел `env` контейнера) важнее ConfigMap chart
(`envFrom`), а `extraEnvFrom` подключается после ConfigMap chart и тоже
перекрывает его. Пользуйтесь этим только для ключей без собственного пути —
иначе значение в values и действующее значение разойдутся.

Применение — `helm upgrade` с **полным** приватным values-файлом: pods
перезапускаются сами, потому что меняется контрольная сумма ConfigMap. После
изменения содержимого вашего существующего Secret перезапустите их вручную:

```sh
cc_helm upgrade consolecrypt server/helm/consolecrypt-server \
  -f "$CC_INSTALL_DIR/values.yaml" --history-max 10 --wait --timeout 10m
cc_kubectl rollout restart deployment/consolecrypt   # только после смены Secret
cc_kubectl get configmap consolecrypt -o yaml        # несекретные CC_* как их видит pod
cc_kubectl exec deployment/consolecrypt -- /usr/local/bin/consolecrypt-server admin limits show
```

### JSON-файл, бинарный файл и systemd

Без контейнеров настройки удобнее хранить в приватном JSON-файле
(`--config /etc/consolecrypt/server.json` или переменная `CC_CONFIG_FILE`). Файл —
один JSON-объект, значения только строками, права `0600` или `0400`, владелец —
пользователь службы. Неизвестный или повторённый ключ, неверный JSON или
недоступный файл останавливают запуск без вывода содержимого. `CC_LOG`,
`RUST_LOG` и `OTEL_*` в файл не принимаются — задайте их в окружении службы.
Пример — [server.example.json](../../server/deploy/native/server.example.json),
unit-файл — [consolecrypt-server.service](../../server/deploy/native/consolecrypt-server.service),
подробности — [native/README.md](../../server/deploy/native/README.md).

```json
{
  "CC_DATABASE_URL": "postgres://consolecrypt@127.0.0.1:5432/consolecrypt?sslmode=disable",
  "CC_DATABASE_PASSWORD": "<пароль базы>",
  "CC_LISTEN_ADDR": "127.0.0.1:8080",
  "CC_METRICS_LISTEN": "127.0.0.1:9090",
  "CC_TRUST_PROXY_HEADERS": "true",
  "CC_REQUIRE_EMAIL_VERIFICATION": "true",
  "CC_MAIL_TRANSPORT": "smtp",
  "CC_MAIL_FROM": "ConsoleCrypt <no-reply@example.org>",
  "CC_SMTP_HOST": "smtp.example.org",
  "CC_SMTP_USERNAME": "mailer@example.org",
  "CC_SMTP_PASSWORD": "<пароль SMTP>",
  "CC_RATE_LIMIT_MODE": "enforce"
}
```

Переменную окружения для службы добавляют drop-in файлом
(`sudo systemctl edit consolecrypt-server`):

```ini
[Service]
Environment=CC_LOG=info,sqlx=warn
```

После правки файла или окружения: `sudo systemctl restart consolecrypt-server`,
затем `sudo -u consolecrypt consolecrypt-server --config
/etc/consolecrypt/server.json healthcheck` и
`journalctl -u consolecrypt-server | grep starting | tail -n 1`. Пароль базы можно
не хранить в JSON-файле: если пароля нет ни в `CC_DATABASE_PASSWORD`, ни в URL,
драйвер берёт стандартную переменную `PGPASSWORD` из окружения службы.

### Пример: общие заметки и команды

Общие заметки требуют основного флага совместного доступа; команды включены по
умолчанию и от него не зависят.

Docker Compose — в `server.env`, затем `cc_compose up -d --wait --wait-timeout 180 server`:

```dotenv
CC_OBJECT_SHARING_ENABLED=true
CC_SHARED_NOTES_ENABLED=true
CC_TEAMS_ENABLED=true
```

Лимиты команд — в `compose.override.yaml`:

```yaml
services:
  server:
    environment:
      CC_MAX_TEAMS_PER_ACCOUNT: "20"
      CC_MAX_TEAM_MEMBERS: "50"
```

Helm:

```yaml
config:
  requireRequestProof: true
  objectSharingEnabled: true
  sharedNotesEnabled: true
extraEnv:
  - name: CC_TEAMS_ENABLED
    value: "true"
  - name: CC_MAX_TEAM_MEMBERS
    value: "50"
```

JSON: `"CC_OBJECT_SHARING_ENABLED": "true", "CC_SHARED_NOTES_ENABLED": "true",
"CC_MAX_TEAM_MEMBERS": "50"`. Проверка: `/v1/meta` → `capabilities.teams: true`;
поддержку заметок клиент видит в `/v1/shares/capabilities` (`supports_notes_v1`).

### Пример: корпоративный вход через Entra ID

Регистрация приложения в Entra ID описана в
[ENTERPRISE.md](ENTERPRISE.md#microsoft-entra-id). Redirect URI —
`https://sync.example.org/v1/auth/oidc/callback`.

Docker Compose. Секреты:

```sh
mkdir -p "$CC_INSTALL_DIR/secrets"
( umask 077
  openssl rand -hex 32 > "$CC_INSTALL_DIR/secrets/oidc-token-key"
  read -rs CC_SECRET && printf '%s' "$CC_SECRET" > "$CC_INSTALL_DIR/secrets/oidc-client-secret"
  unset CC_SECRET )
sudo chown 65532:65532 "$CC_INSTALL_DIR"/secrets/*
sudo chmod 0400 "$CC_INSTALL_DIR"/secrets/*
```

`$CC_INSTALL_DIR/compose.override.yaml` (замените `/home/admin/.config/consolecrypt-docker`
своим `$CC_INSTALL_DIR`):

```yaml
services:
  server:
    environment:
      CC_PUBLIC_URL: https://sync.example.org
      CC_AUTH_MODE: enterprise
      CC_AUTH_PROVIDER: oidc
      CC_AUTH_DISPLAY_NAME: Example SSO
      CC_AUTH_ALLOWED_DOMAINS: example.org
      CC_OIDC_PRESET: entra
      CC_OIDC_ISSUER: https://login.microsoftonline.com/<tenant-id>/v2.0
      CC_OIDC_CLIENT_ID: <application-client-id>
      CC_OIDC_REQUIRED_CLAIM: roles=ConsoleCrypt.User
      CC_OIDC_CLIENT_SECRET_FILE: /run/secrets/oidc-client-secret
      CC_OIDC_TOKEN_KEY_FILE: /run/secrets/oidc-token-key
    secrets: [oidc-client-secret, oidc-token-key]
secrets:
  oidc-client-secret:
    file: /home/admin/.config/consolecrypt-docker/secrets/oidc-client-secret
  oidc-token-key:
    file: /home/admin/.config/consolecrypt-docker/secrets/oidc-token-key
```

```sh
cc_compose config --quiet
cc_compose up -d --wait --wait-timeout 180 server
cc_compose exec -T server /usr/local/bin/consolecrypt-server admin auth test
```

Caddy из примера отдаёт только API: ссылки в письмах на
`https://sync.example.org/account` вернут 404, коды из писем работают в приложении.

Helm. Secret и values:

```sh
cc_kubectl create secret generic consolecrypt-oidc \
  --from-file=client-secret="$CC_INSTALL_DIR/secrets/oidc-client-secret" \
  --from-file=token-key="$CC_INSTALL_DIR/secrets/oidc-token-key"
```

```yaml
config:
  publicUrl: https://sync.example.org
auth:
  mode: enterprise
  provider: oidc
  displayName: Example SSO
  allowedDomains: [example.org]
  oidc:
    preset: entra
    issuer: https://login.microsoftonline.com/<tenant-id>/v2.0
    clientId: <application-client-id>
    requiredClaim: roles=ConsoleCrypt.User
    existingSecret: consolecrypt-oidc
```

JSON или systemd — те же ключи, что в override-файле, а `*_FILE` указывают на
файлы с правами `0400`, принадлежащие пользователю службы, например
`/etc/consolecrypt/secrets/oidc-client-secret`.

### Пример: вход через Active Directory (LDAP)

Подготовка учётки и сертификата — [ENTERPRISE.md](ENTERPRISE.md#active-directory-и-ldap).
Docker Compose, `compose.override.yaml` (файлы `ldap-bind-password` и `ad-ca.pem` в
`$CC_INSTALL_DIR/secrets`, владелец 65532, права `0400`):

```yaml
services:
  server:
    environment:
      CC_AUTH_MODE: enterprise
      CC_AUTH_PROVIDER: ldap
      CC_AUTH_DISPLAY_NAME: ACME
      CC_AUTH_ALLOWED_DOMAINS: acme.com
      CC_LDAP_URL: ldaps://dc1.acme.local:636
      CC_LDAP_CA_FILE: /run/secrets/ad-ca.pem
      CC_LDAP_BIND_DN: CN=svc-consolecrypt,OU=Service,DC=acme,DC=local
      CC_LDAP_BIND_PASSWORD_FILE: /run/secrets/ldap-bind-password
      CC_LDAP_BASE_DN: DC=acme,DC=local
      CC_LDAP_REQUIRED_GROUP: CN=ConsoleCrypt,OU=Groups,DC=acme,DC=local
      CC_LDAP_MAX_FAILURES: "3"
      CC_LDAP_FAILURE_WINDOW_MINUTES: "30"
    secrets: [ldap-bind-password, ad-ca.pem]
secrets:
  ldap-bind-password:
    file: /home/admin/.config/consolecrypt-docker/secrets/ldap-bind-password
  ad-ca.pem:
    file: /home/admin/.config/consolecrypt-docker/secrets/ad-ca.pem
```

Контейнер должен разрешать DNS-имя контроллера домена; если Docker использует
другой DNS, добавьте сервису `dns:` или `extra_hosts:`. Проверка пользователя без
пароля: `cc_compose exec -T server /usr/local/bin/consolecrypt-server admin auth
test --login alice@acme.com`.

Helm:

```sh
cc_kubectl create secret generic consolecrypt-ldap \
  --from-file=bind-password="$CC_INSTALL_DIR/secrets/ldap-bind-password" \
  --from-file=ca.pem="$CC_INSTALL_DIR/secrets/ad-ca.pem"
```

```yaml
auth:
  mode: enterprise
  provider: ldap
  displayName: ACME
  allowedDomains: [acme.com]
  ldap:
    url: ldaps://dc1.acme.local:636
    bindDn: CN=svc-consolecrypt,OU=Service,DC=acme,DC=local
    baseDn: DC=acme,DC=local
    requiredGroup: CN=ConsoleCrypt,OU=Groups,DC=acme,DC=local
    maxFailures: 3
    failureWindowMinutes: 30
    existingSecret: consolecrypt-ldap
    caKey: ca.pem
```

### Пример: лимиты запросов из observe в enforce

1. Неделю после обновления до 0.2.2 смотрите метрику
   `cc_rate_limit_observed_total{limiter}` (порт метрик; в примере Docker он
   выключен — включите `CC_METRICS_LISTEN` в override-файле и опубликуйте порт
   только на `127.0.0.1`) или события аудита `limit_exceeded`.
2. Если обычные пользователи упираются в лимит, поднимите его, например
   `CC_LIMIT_PUSH_ACCOUNT_RATE=600/min`, или переопределите для одного аккаунта
   командой `admin limits set`.
3. Переключите режим.

Docker Compose: в `server.env` — `CC_RATE_LIMIT_MODE=enforce`, поднятые лимиты — в
`compose.override.yaml`:

```yaml
services:
  server:
    environment:
      CC_METRICS_LISTEN: 0.0.0.0:9090
      CC_LIMIT_PUSH_ACCOUNT_RATE: "600/min"
      CC_LIMIT_PUSH_ACCOUNT_BURST: "600"
      CC_LIMIT_RECIPIENT_LOOKUP_ACCOUNT_PER_DAY: "100"
    ports:
      - "127.0.0.1:9090:9090"
```

Helm:

```yaml
config:
  rateLimit:
    mode: enforce
    limits:
      push_account: {rate: "600/min", burst: 600}
      recipient_lookup_account: {perDay: 100}
```

После перезапуска вывод `admin limits show` начинается строкой
`request limits: enforce` и показывает действующие значения (переопределения
аккаунта отмечены `*`); отказы считает `cc_rate_limited_total{limiter}`.

### Пример: поднять квоты

Для всего сервера. Docker Compose: `CC_MAX_VAULT_OBJECTS` и
`CC_MAX_DEVICES_PER_ACCOUNT` — в `server.env`, остальное — в override-файле:

```dotenv
CC_MAX_VAULT_OBJECTS=200000
CC_MAX_DEVICES_PER_ACCOUNT=40
```

```yaml
services:
  server:
    environment:
      CC_MAX_VAULT_BYTES: "4294967296"
      CC_MAX_VAULTS_PER_ACCOUNT: "100"
      CC_NEW_DEVICES_PER_ACCOUNT_PER_DAY: "20"
```

Helm:

```yaml
config:
  quotas:
    maxVaultBytes: 4294967296
    maxVaultsPerAccount: 100
    maxVaultObjects: 200000
    maxDevicesPerAccount: 40
    newDevicesPerAccountPerDay: 20
```

Для одного аккаунта — без перезапуска, не позже чем через 30 секунд:

```sh
cc_compose exec -T server /usr/local/bin/consolecrypt-server admin limits set \
  --email user@example.org max_vault_bytes=4294967296 max_vault_objects=200000
cc_compose exec -T server /usr/local/bin/consolecrypt-server admin limits show --email user@example.org
```

`CC_MAX_DEVICES_PER_ACCOUNT` не может быть больше 64, `CC_MAX_VAULT_BYTES` — меньше
1 MiB. Место на диске PostgreSQL планируйте с учётом квоты на хранилище и числа
аккаунтов.

### Пример: письма без SMTP — где взять код

Без SMTP письма никуда не отправляются. Коды подтверждения email, смены пароля
и ссылки «Это не я» оператор получает одним из двух способов.

**`CC_MAIL_TRANSPORT=file` — только для локального или тестового сервера.**
Каждое письмо записывается файлом в `CC_MAIL_DIR` (по умолчанию `./.dev-mail`
относительно рабочего каталога процесса; в разработческом
`server/docker-compose.yml` — `server/.dev-mail` на хосте):

```dotenv
CC_MAIL_TRANSPORT=file
CC_MAIL_DIR=/path/to/mail
```

Имя файла — `<время UTC>-<тип>-<id>.eml`, например
`20261026T205345-password_reset-….eml`. Тип письма с кодом: `verify_email` —
подтверждение адреса, `password_reset` — смена пароля, `new_device` — вход с
нового устройства («Это не я»). Остальные типы (`password_changed`,
`device_revoked` и др.) — уведомления без кода.

Текст письма закодирован в base64, поэтому `cat` его не покажет. Последнее
письмо смены пароля можно прочитать так (для подтверждения email замените
`password_reset` на `verify_email`):

```sh
python3 - "$(ls -t "$CC_MAIL_DIR"/*-password_reset-*.eml | head -1)" <<'PY'
import sys
from email import message_from_binary_file, policy
with open(sys.argv[1], 'rb') as f:
    msg = message_from_binary_file(f, policy=policy.default)
print(msg['subject'])
print(msg.get_body(('plain',)).get_content())
PY
```

На macOS файл можно открыть и в «Почте»: `open файл.eml`.

Код вставляется на страницу аккаунта: встроенную `/account` сервера
(`CC_WEB_ACCOUNT=true`, «Подтвердить email» или «Забыли пароль? → У меня уже
есть код») или страницу вашего сайта. Код подтверждения email принимает и
приложение. Кнопки-ссылки в письмах появляются, только если задан
`CC_PUBLIC_URL`, иначе в письме только код. Файлы содержат действующие
одноразовые коды и создаются с правами `0600`: не используйте `file` на
публичном сервере и удаляйте каталог, когда он больше не нужен.

**`CC_MAIL_TRANSPORT=disabled` (по умолчанию).** Писем нет совсем. Оператор
сначала сам проверяет, что адрес принадлежит пользователю, затем подтверждает
его или выдаёт код смены пароля:

```sh
consolecrypt-server admin verify-email --email user@example.org
consolecrypt-server admin reset-token --email user@example.org
```

`reset-token` печатает одноразовый код; он действует `CC_PASSWORD_RESET_TTL_SECS`
(по умолчанию 1 час) и вводится там же, где код из письма. В Docker Compose и
Kubernetes команды выполняются внутри контейнера:
`cc_compose exec -T server /usr/local/bin/consolecrypt-server admin …` или
`cc_kubectl exec deployment/consolecrypt -- /usr/local/bin/consolecrypt-server admin …`.

## Проверка зависимостей сервера

Для разработчиков и тех, кто собирает образ сам. `server/scripts/dependency_audit.py check`
запускает `cargo deny check advisories bans sources licenses` для `server` и
`crates` и проверяет, что неопубликованные crates — собственные (`cc-*`,
`consolecrypt-server`) под `AGPL-3.0-only`:

```sh
cargo install --locked cargo-deny@0.20.2
python3 server/scripts/dependency_audit.py check
```

CI выполняет то же на GitHub-hosted `ubuntu-24.04`: в `validate` тегового выпуска
(провал останавливает сборку образа) и в ежедневном `dependency-audit.yml`,
который также проверяет pull request с изменёнными зависимостями, открывает
или обновляет issue «Уязвимые зависимости» и закрывает его после чистого прогона.
`cargo-deny` скачивается из GitHub Releases с проверкой SHA-256 из скрипта.

Политика (`server/deny.toml`, `crates/deny.toml`): уязвимые и yanked-версии
запрещены; unmaintained — для прямых зависимостей; TLS только rustls (`native-tls`,
`openssl`, `openssl-sys` запрещены); git-зависимостей нет. `cc-protocol` линкуется
клиентом, поэтому `crates/` следует более строгому списку лицензий клиента.
Исключение добавляется в `ignore` соответствующего `deny.toml` только с
идентификатором совета, причиной, владельцем и датой пересмотра (не позже трёх
месяцев).

Для `chrono` 0.4.45 исключение по прекращению поддержки действует до 21 января
2027 г. Переход на `time` требует проверки старых записей PostgreSQL, UTC,
точности долей секунды и подписанных сообщений между разными версиями клиента и сервера.
Перед отправкой образа CI формирует перечень компонентов CycloneDX для каждой
архитектуры. Архив `image-sbom-*` доступен в GitHub Actions 30 дней.

---

## English

This part covers how to set server parameters with every installation method,
with worked examples. The installation steps above are in Russian; every key is
described in English in [CONFIGURATION.md](CONFIGURATION.md#english), and
enterprise sign-in in [ENTERPRISE.md](ENTERPRISE.md#english).

### Rules for every method

- Parameter names are the same everywhere: the `CC_*` variables of
  [CONFIGURATION.md](CONFIGURATION.md#english).
- The process environment wins over the JSON file; an empty variable means "not
  set" (the default applies).
- A variable with a typo in its name is silently ignored; an invalid **value**
  stops the start with `invalid configuration: <KEY>: …`.
- Changes apply only after a restart (except `admin limits set`).
- Enterprise secrets are files only (`*_FILE`); database and SMTP passwords go
  through the environment or a private JSON file. There are no other `*_FILE`
  variants.

To verify: the `starting` log line shows the effective configuration (passwords
redacted); `/v1/meta` shows registration, address verification, sign-in mode,
teams and device protection; `admin limits show` and `admin auth status` show
limits, quotas and sign-in.

### Docker Compose

Compose passes the server only the `environment:` block of the `server`
service. `server.env` is interpolated into `compose.yaml` (`--env-file`) but does
not reach the container itself: `CC_LIMIT_PUSH_ACCOUNT_RATE=600/min` in
`server.env` changes nothing unless `compose.yaml` uses it.

1. **Keys changed in `server.env`** — written as `${KEY:-value}` in
   `compose.yaml`: `CC_DATABASE_PASSWORD`, `CC_RUN_MIGRATIONS`,
   `CC_REGISTRATION_OPEN`, `CC_MAIL_TRANSPORT`, `CC_MAIL_FROM`, `CC_SMTP_HOST`,
   `CC_SMTP_PORT`, `CC_SMTP_TLS`, `CC_SMTP_USERNAME`, `CC_SMTP_PASSWORD`, the seven
   sharing flags, `CC_DEVICE_PROTECTION_ENABLED`, `CC_NEW_DEVICE_MAIL_ENABLED`,
   `CC_DEVICE_QUARANTINE_DAYS`, `CC_TEAMS_ENABLED`, `CC_RATE_LIMIT_MODE`,
   `CC_QUOTAS_V2_ENABLED`, `CC_MAX_DEVICES_PER_ACCOUNT`, `CC_MAX_VAULT_OBJECTS`,
   plus Compose's own `CC_SERVER_VERSION`, `CC_SERVER_IMAGE`, `CC_DOMAIN`,
   `CC_HTTP_PORT`, `CC_POSTGRES_ADMIN_PASSWORD`. Quote values containing `$`, `#`,
   spaces or quotes with single quotes.
2. **Every other key goes into a private `compose.override.yaml`** next to
   `server.env` — keys that `compose.yaml` does not list (`CC_LIMIT_*`,
   `CC_MAX_VAULT_BYTES`, `CC_MAX_TEAM_MEMBERS`, `CC_AUTH_*`, `CC_OIDC_*`,
   `CC_LDAP_*`, retention…) and keys it hard-codes (`CC_DATABASE_URL`,
   `CC_DATABASE_CONNECT_TIMEOUT_SECS`, `CC_LISTEN_ADDR`, `CC_METRICS_LISTEN`,
   `CC_PUBLIC_URL`, `CC_REQUIRE_EMAIL_VERIFICATION`, `CC_REQUIRE_REQUEST_PROOF`,
   `CC_TRUST_PROXY_HEADERS`, `CC_EVENT_BUS`, `CC_HSTS`, `CC_LOG_FORMAT`). The
   override's `environment:` replaces values of the same name. Write values as
   quoted strings and paths as absolute paths, and include the file with a
   second `-f` in every command:

   ```sh
   cc_compose() {
     docker compose --env-file "$CC_INSTALL_DIR/server.env" \
       -f "$CC_COMPOSE_FILE" -f "$CC_INSTALL_DIR/compose.override.yaml" \
       --profile https "$@"
   }
   ```

   An `env_file:` entry on the service works too, but `compose.yaml`'s
   `environment:` wins over `env_file`, so the keys listed above still belong in
   `environment:`.
3. **Secret files** (enterprise `*_FILE` keys and CA certificates): non-Swarm
   Compose mounts `secrets:` as plain files at `/run/secrets/<name>` with the host
   owner and mode. The image runs as UID 65532, so
   `sudo chown 65532:65532 "$CC_INSTALL_DIR"/secrets/*` and
   `sudo chmod 0400 "$CC_INSTALL_DIR"/secrets/*`. A read-only bind mount
   (`…/secrets:/run/secrets/consolecrypt:ro`) works as well.
4. **Apply and verify**:

   ```sh
   cc_compose config --quiet
   cc_compose up -d --wait --wait-timeout 180 server
   cc_compose logs --no-log-prefix server | grep '"starting"' | tail -n 1
   curl --fail --silent --show-error "$CC_API_ORIGIN/v1/meta" | python3 -m json.tool
   cc_compose exec -T server /usr/local/bin/consolecrypt-server admin limits show
   ```

   `up -d` recreates the container only when its configuration changed; volume
   data is kept. Never use `down -v`.

### Plain `docker run`

Pass keys with `-e KEY=value` or `--env-file`. Note that `docker run --env-file`
takes values literally and **does not strip quotes**, so the quoted `server.env`
written by `init-config.py` does not fit it — write unquoted values. Passwords are
easier to keep in a private JSON file mounted read-only:

```sh
sudo install -d -m 0750 /etc/consolecrypt
sudo install -m 0400 -o 65532 -g 65532 server.json /etc/consolecrypt/server.json
docker run -d --name consolecrypt-server --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  -p 127.0.0.1:8080:8080 \
  -v /etc/consolecrypt/server.json:/etc/consolecrypt/server.json:ro \
  -v /etc/consolecrypt/secrets:/run/secrets/consolecrypt:ro \
  -e CC_TRUST_PROXY_HEADERS=true \
  "ghcr.io/evsikovas/consolecrypt-server:$CC_SERVER_VERSION" \
  --config /etc/consolecrypt/server.json serve
```

`CC_SERVER_VERSION` is the server release (as in the Docker Compose example).
The image already sets `CC_LISTEN_ADDR=0.0.0.0:8080`,
`CC_METRICS_LISTEN=0.0.0.0:9090`, `CC_LOG_FORMAT=json` and `CC_SOURCE_CODE_URL`;
container environment wins over the JSON file, so change these four with `-e`.
To change parameters, `docker rm -f consolecrypt-server` and run the same
`docker run` again (data lives in PostgreSQL). Admin commands:
`docker exec consolecrypt-server /usr/local/bin/consolecrypt-server --config
/etc/consolecrypt/server.json admin …`.

### Kubernetes: Helm

The chart turns values blocks into `CC_*` variables: non-secret ones into a
ConfigMap, the database URL and SMTP password into a Secret or `secretKeyRef`
references to yours. The "Helm" column of [CONFIGURATION.md](CONFIGURATION.md#english)
maps every key. Empty strings are omitted, so the server default applies.

| What | Where in values |
|---|---|
| flags, tokens, quotas, limits, WebSocket, maintenance, logging | `config.*` (`config.rateLimit.limits` → `CC_LIMIT_*`) |
| enterprise sign-in | `auth.*`; secrets `auth.oidc.existingSecret` / `auth.ldap.existingSecret` |
| mail | `mail.*`; password `mail.smtp.existingSecret` |
| database | `database.*` or `postgresql.*`; migrations `migrations.*` |
| metrics | `metrics.enabled` (`CC_METRICS_LISTEN`) |
| keys without a chart path (`CC_TEAMS_ENABLED`, `CC_MAX_TEAMS_PER_ACCOUNT`, `CC_MAX_TEAM_MEMBERS`, `RUST_LOG`, `OTEL_*`, an external `CC_DATABASE_PASSWORD`) | `extraEnv` |

```yaml
extraEnv:
  - name: CC_MAX_TEAM_MEMBERS
    value: "50"
  - name: CC_DATABASE_PASSWORD          # external database password apart from the URL
    valueFrom:
      secretKeyRef: {name: consolecrypt-database, key: password}
```

`extraEnv` (the container's `env`) wins over the chart ConfigMap (`envFrom`);
`extraEnvFrom` is added after the chart ConfigMap and overrides it as well. Use
this only for keys without their own path, or values and effective settings drift
apart. Apply with `helm upgrade` and the **complete** private values file — pods
roll by themselves because the ConfigMap checksum changes; after changing the
content of an existing Secret, run `kubectl rollout restart
deployment/consolecrypt`. `kubectl get configmap consolecrypt -o yaml` shows the
non-secret `CC_*` values as the pod sees them.

### JSON file, binary and systemd

Without containers keep settings in a private JSON file (`--config
/etc/consolecrypt/server.json` or `CC_CONFIG_FILE`): one JSON object, string values
only, mode `0600` or `0400`, owned by the service user. An unknown or duplicated
key, invalid JSON or an unreadable file stops the start without printing the
content. `CC_LOG`, `RUST_LOG` and `OTEL_*` are not accepted in the file — set them
in the service environment with a drop-in (`sudo systemctl edit
consolecrypt-server`, `[Service]` / `Environment=CC_LOG=info,sqlx=warn`). See
[server.example.json](../../server/deploy/native/server.example.json), the
[systemd unit](../../server/deploy/native/consolecrypt-server.service) and the
[native README](../../server/deploy/native/README.md). After editing:
`sudo systemctl restart consolecrypt-server`, then
`sudo -u consolecrypt consolecrypt-server --config /etc/consolecrypt/server.json healthcheck`.
If neither `CC_DATABASE_PASSWORD` nor the URL holds the database password, the
driver reads the standard `PGPASSWORD` from the service environment.

### Example: shared notes and teams

Shared notes need the main sharing flag; teams are on by default and independent
of it. Docker Compose, `server.env` (then `cc_compose up -d --wait
--wait-timeout 180 server`):

```dotenv
CC_OBJECT_SHARING_ENABLED=true
CC_SHARED_NOTES_ENABLED=true
CC_TEAMS_ENABLED=true
```

Team limits in `compose.override.yaml`:

```yaml
services:
  server:
    environment:
      CC_MAX_TEAMS_PER_ACCOUNT: "20"
      CC_MAX_TEAM_MEMBERS: "50"
```

Helm:

```yaml
config:
  requireRequestProof: true
  objectSharingEnabled: true
  sharedNotesEnabled: true
extraEnv:
  - name: CC_TEAMS_ENABLED
    value: "true"
  - name: CC_MAX_TEAM_MEMBERS
    value: "50"
```

JSON: `"CC_OBJECT_SHARING_ENABLED": "true", "CC_SHARED_NOTES_ENABLED": "true",
"CC_MAX_TEAM_MEMBERS": "50"`. Check `capabilities.teams: true` in `/v1/meta`; the
client sees note support in `/v1/shares/capabilities` (`supports_notes_v1`).

### Example: corporate sign-in with Entra ID

Register the app as described in [ENTERPRISE.md](ENTERPRISE.md#microsoft-entra-id-1)
with the redirect URI `https://sync.example.org/v1/auth/oidc/callback`.

Docker Compose — secrets:

```sh
mkdir -p "$CC_INSTALL_DIR/secrets"
( umask 077
  openssl rand -hex 32 > "$CC_INSTALL_DIR/secrets/oidc-token-key"
  read -rs CC_SECRET && printf '%s' "$CC_SECRET" > "$CC_INSTALL_DIR/secrets/oidc-client-secret"
  unset CC_SECRET )
sudo chown 65532:65532 "$CC_INSTALL_DIR"/secrets/*
sudo chmod 0400 "$CC_INSTALL_DIR"/secrets/*
```

`$CC_INSTALL_DIR/compose.override.yaml` (replace
`/home/admin/.config/consolecrypt-docker` with your `$CC_INSTALL_DIR`):

```yaml
services:
  server:
    environment:
      CC_PUBLIC_URL: https://sync.example.org
      CC_AUTH_MODE: enterprise
      CC_AUTH_PROVIDER: oidc
      CC_AUTH_DISPLAY_NAME: Example SSO
      CC_AUTH_ALLOWED_DOMAINS: example.org
      CC_OIDC_PRESET: entra
      CC_OIDC_ISSUER: https://login.microsoftonline.com/<tenant-id>/v2.0
      CC_OIDC_CLIENT_ID: <application-client-id>
      CC_OIDC_REQUIRED_CLAIM: roles=ConsoleCrypt.User
      CC_OIDC_CLIENT_SECRET_FILE: /run/secrets/oidc-client-secret
      CC_OIDC_TOKEN_KEY_FILE: /run/secrets/oidc-token-key
    secrets: [oidc-client-secret, oidc-token-key]
secrets:
  oidc-client-secret:
    file: /home/admin/.config/consolecrypt-docker/secrets/oidc-client-secret
  oidc-token-key:
    file: /home/admin/.config/consolecrypt-docker/secrets/oidc-token-key
```

Then `cc_compose config --quiet`, `cc_compose up -d --wait --wait-timeout 180
server` and `cc_compose exec -T server /usr/local/bin/consolecrypt-server admin
auth test`. The example Caddy serves only the API, so mail links to
`https://sync.example.org/account` answer 404; the codes in mails work in the app.

Helm:

```sh
cc_kubectl create secret generic consolecrypt-oidc \
  --from-file=client-secret="$CC_INSTALL_DIR/secrets/oidc-client-secret" \
  --from-file=token-key="$CC_INSTALL_DIR/secrets/oidc-token-key"
```

```yaml
config:
  publicUrl: https://sync.example.org
auth:
  mode: enterprise
  provider: oidc
  displayName: Example SSO
  allowedDomains: [example.org]
  oidc:
    preset: entra
    issuer: https://login.microsoftonline.com/<tenant-id>/v2.0
    clientId: <application-client-id>
    requiredClaim: roles=ConsoleCrypt.User
    existingSecret: consolecrypt-oidc
```

JSON or systemd: the same keys as the override file; the `*_FILE` paths point at
files with mode `0400` owned by the service user.

### Example: Active Directory (LDAP) sign-in

Prepare the service account and certificate as in
[ENTERPRISE.md](ENTERPRISE.md#active-directory-and-ldap). Docker Compose,
`compose.override.yaml` (`ldap-bind-password` and `ad-ca.pem` in
`$CC_INSTALL_DIR/secrets`, owner 65532, mode `0400`):

```yaml
services:
  server:
    environment:
      CC_AUTH_MODE: enterprise
      CC_AUTH_PROVIDER: ldap
      CC_AUTH_DISPLAY_NAME: ACME
      CC_AUTH_ALLOWED_DOMAINS: acme.com
      CC_LDAP_URL: ldaps://dc1.acme.local:636
      CC_LDAP_CA_FILE: /run/secrets/ad-ca.pem
      CC_LDAP_BIND_DN: CN=svc-consolecrypt,OU=Service,DC=acme,DC=local
      CC_LDAP_BIND_PASSWORD_FILE: /run/secrets/ldap-bind-password
      CC_LDAP_BASE_DN: DC=acme,DC=local
      CC_LDAP_REQUIRED_GROUP: CN=ConsoleCrypt,OU=Groups,DC=acme,DC=local
      CC_LDAP_MAX_FAILURES: "3"
      CC_LDAP_FAILURE_WINDOW_MINUTES: "30"
    secrets: [ldap-bind-password, ad-ca.pem]
secrets:
  ldap-bind-password:
    file: /home/admin/.config/consolecrypt-docker/secrets/ldap-bind-password
  ad-ca.pem:
    file: /home/admin/.config/consolecrypt-docker/secrets/ad-ca.pem
```

The container must resolve the domain controller's DNS name (add `dns:` or
`extra_hosts:` to the service if Docker uses another resolver). Look a user up
without a password: `cc_compose exec -T server /usr/local/bin/consolecrypt-server
admin auth test --login alice@acme.com`.

Helm:

```sh
cc_kubectl create secret generic consolecrypt-ldap \
  --from-file=bind-password="$CC_INSTALL_DIR/secrets/ldap-bind-password" \
  --from-file=ca.pem="$CC_INSTALL_DIR/secrets/ad-ca.pem"
```

```yaml
auth:
  mode: enterprise
  provider: ldap
  displayName: ACME
  allowedDomains: [acme.com]
  ldap:
    url: ldaps://dc1.acme.local:636
    bindDn: CN=svc-consolecrypt,OU=Service,DC=acme,DC=local
    baseDn: DC=acme,DC=local
    requiredGroup: CN=ConsoleCrypt,OU=Groups,DC=acme,DC=local
    maxFailures: 3
    failureWindowMinutes: 30
    existingSecret: consolecrypt-ldap
    caKey: ca.pem
```

### Example: request limits from observe to enforce

1. For a week after upgrading to 0.2.2 watch `cc_rate_limit_observed_total{limiter}`
   (the metrics port; the Docker example turns it off — enable `CC_METRICS_LISTEN`
   in the override and publish the port on `127.0.0.1` only) or the
   `limit_exceeded` audit events.
2. If ordinary users hit a limit, raise it (e.g.
   `CC_LIMIT_PUSH_ACCOUNT_RATE=600/min`) or override it for one account with
   `admin limits set`.
3. Switch the mode. Docker Compose: `CC_RATE_LIMIT_MODE=enforce` in `server.env`,
   raised limits in `compose.override.yaml`:

```yaml
services:
  server:
    environment:
      CC_METRICS_LISTEN: 0.0.0.0:9090
      CC_LIMIT_PUSH_ACCOUNT_RATE: "600/min"
      CC_LIMIT_PUSH_ACCOUNT_BURST: "600"
      CC_LIMIT_RECIPIENT_LOOKUP_ACCOUNT_PER_DAY: "100"
    ports:
      - "127.0.0.1:9090:9090"
```

Helm:

```yaml
config:
  rateLimit:
    mode: enforce
    limits:
      push_account: {rate: "600/min", burst: 600}
      recipient_lookup_account: {perDay: 100}
```

After the restart `admin limits show` starts with `request limits: enforce` and
lists the effective values (account overrides are marked `*`); refusals are
counted by `cc_rate_limited_total{limiter}`.

### Example: raising quotas

Server-wide. Docker Compose: `CC_MAX_VAULT_OBJECTS` and
`CC_MAX_DEVICES_PER_ACCOUNT` in `server.env`, the rest in the override:

```dotenv
CC_MAX_VAULT_OBJECTS=200000
CC_MAX_DEVICES_PER_ACCOUNT=40
```

```yaml
services:
  server:
    environment:
      CC_MAX_VAULT_BYTES: "4294967296"
      CC_MAX_VAULTS_PER_ACCOUNT: "100"
      CC_NEW_DEVICES_PER_ACCOUNT_PER_DAY: "20"
```

Helm:

```yaml
config:
  quotas:
    maxVaultBytes: 4294967296
    maxVaultsPerAccount: 100
    maxVaultObjects: 200000
    maxDevicesPerAccount: 40
    newDevicesPerAccountPerDay: 20
```

One account, without a restart (applies within 30 seconds):

```sh
cc_compose exec -T server /usr/local/bin/consolecrypt-server admin limits set \
  --email user@example.org max_vault_bytes=4294967296 max_vault_objects=200000
cc_compose exec -T server /usr/local/bin/consolecrypt-server admin limits show --email user@example.org
```

`CC_MAX_DEVICES_PER_ACCOUNT` cannot exceed 64 and `CC_MAX_VAULT_BYTES` cannot be
below 1 MiB. Plan PostgreSQL disk space for the per-vault quota and the number of
accounts.

### Example: mail without SMTP — where to get the code

Without SMTP no mail leaves the server. The operator gets email confirmation
codes, password reset codes and "This wasn't me" links in one of two ways.

**`CC_MAIL_TRANSPORT=file` — local or test servers only.** Each message is
written as a file into `CC_MAIL_DIR` (default `./.dev-mail`, relative to the
process working directory; with the development `server/docker-compose.yml` it
is `server/.dev-mail` on the host):

```dotenv
CC_MAIL_TRANSPORT=file
CC_MAIL_DIR=/path/to/mail
```

File names are `<UTC time>-<kind>-<id>.eml`, for example
`20261026T205345-password_reset-….eml`. Kinds that carry a code:
`verify_email` (confirm the address), `password_reset` (new password),
`new_device` (sign-in from a new device, "This wasn't me"). The other kinds
(`password_changed`, `device_revoked` and so on) are notices without a code.

The message text is base64-encoded, so `cat` will not show it. To read the
latest password reset message (for email confirmation use `verify_email`
instead of `password_reset`):

```sh
python3 - "$(ls -t "$CC_MAIL_DIR"/*-password_reset-*.eml | head -1)" <<'PY'
import sys
from email import message_from_binary_file, policy
with open(sys.argv[1], 'rb') as f:
    msg = message_from_binary_file(f, policy=policy.default)
print(msg['subject'])
print(msg.get_body(('plain',)).get_content())
PY
```

On macOS the file also opens in Mail: `open file.eml`.

The code goes into an account page: the server's built-in `/account`
(`CC_WEB_ACCOUNT=true`, "Confirm email" or "Forgot password? → I already have
a code") or your website's page. The app also accepts the email confirmation
code. Mail carries link buttons only when `CC_PUBLIC_URL` is set; otherwise it
carries just the code. The files hold live single-use codes and are created
with mode `0600`: do not use `file` on a public server, and delete the
directory when you no longer need it.

**`CC_MAIL_TRANSPORT=disabled` (default).** No mail at all. The operator first
checks that the address belongs to the user, then confirms it or issues a
password reset code:

```sh
consolecrypt-server admin verify-email --email user@example.org
consolecrypt-server admin reset-token --email user@example.org
```

`reset-token` prints a single-use code, valid for `CC_PASSWORD_RESET_TTL_SECS`
(1 hour by default), entered wherever a mailed code would be. With Docker
Compose or Kubernetes run the commands inside the container:
`cc_compose exec -T server /usr/local/bin/consolecrypt-server admin …` or
`cc_kubectl exec deployment/consolecrypt -- /usr/local/bin/consolecrypt-server admin …`.
