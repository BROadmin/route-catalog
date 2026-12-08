# Каталог маршрутов для Keenetic и Netcraze

Отдельный статический сайт в стиле BROray с разделами `foreign` и `russian`. Стартовые 70 карточек входят в расширенный каталог. Из карточки можно скачать доступные форматы. BAT содержит до 1024 маршрутов IPv4, `_domen.txt` — домены, `_ip.txt` — один список IPv4 и IPv6 в CIDR. У доменных источников есть TXT для «Маршрутов DNS» в KeeneticOS и NDMS 5.0+. Большие IP-наборы сохраняются целиком в TXT.

## Локальный запуск

Требуется Python 3.11+. Пакеты из PyPI для сборки и проверок не нужны.

```sh
python -m unittest discover -s tests -v
python app_publication.py build --output public
python app_publication.py verify public
python -m http.server 8765 --bind 127.0.0.1 --directory public
```

Сайт открывается по адресу `http://127.0.0.1:8765/`. Для повторной сборки используйте новый каталог вывода. Публикация получает целый набор из одного запуска, включая поисковые данные и SHA-256 всех выгрузок.

## Данные и модерация

BROray получает 70 проверенных наборов по прежним адресам из корневого манифеста. В разделе «Расширенный каталог» по адресу /expanded/ доступны полные списки для ручного скачивания. Снимок для приложения хранится в data/broray-app-profile.json. Обновление расширенного каталога не расширяет подсети этих 70 наборов. Перед публикацией проверяются обе версии и контрольные суммы всех файлов.

`data/catalog.json` содержит принятые карточки, домены, сети и происхождение записей. Первые 70 карточек воспроизводятся из контрольной точки BROray 3.5.12-r10 через `tools/seed_from_broray.py`. `tools/expand_catalog.py` объединяет их с публичными снимками источников. SHA-256 исходных выгрузок и ссылки на закреплённые версии сохраняются в манифесте.

| Источник | Данные |
| --- | --- |
| [RockBlack](https://github.com/RockBlack-VPN/ip-address) | BAT и имена сервисов в `Global` и `RU-RU` |
| [iplist](https://github.com/rekryt/iplist) | Домены и сети из основного, beta и российского порталов |
| [V2Fly Domain List Community](https://github.com/v2fly/domain-list-community) | Доменные записи, включая вложенные списки сервисов |
| [impDomain](https://impdomain.com/) | Пары источников для стартовых карточек и дополнительные имена из публичного каталога |
| [IP Routes RU](https://github.com/robocyyp/ip-routes-ru) | Отдельный сводный набор статических маршрутов Рунета |
| [Mobile Internet Whitelist](https://github.com/hxehex/russia-mobile-internet-whitelist) | Отдельный сводный список доменов и CIDR |
| [Cloudflare](https://developers.cloudflare.com/api/resources/ips/methods/list/) и [Fastly](https://www.fastly.com/documentation/reference/api/utils/public-ip-list/) | Официальные IPv4 и IPv6 сетей CDN в отдельных карточках |
| [Amazon CloudFront](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/LocationsOfEdgeServers.html) | Префиксы с меткой сервиса `CLOUDFRONT` |
| [GitHub Meta](https://docs.github.com/en/rest/meta/meta) | Сети основных сервисов Web, API и Git |
| [Microsoft 365](https://learn.microsoft.com/en-us/microsoft-365/enterprise/microsoft-365-ip-web-service?view=o365-worldwide) | Обязательные конечные точки Common, Exchange, SharePoint и Skype/Teams |

Генератор отсекает служебные сети и объединяет дубли. Поддомены уже включённых имён не дублируются в новых выгрузках, поскольку Keenetic и Netcraze учитывают их автоматически. Публикация сохраняет лицензии исходных данных. [Маршруты DNS Keenetic](https://support.keenetic.com/carrier/kn-1721/en/51150-dns-based-routes.html) · [Маршруты DNS Netcraze](https://support.netcraze.ru/giga/nc-1013/ru/51150-dns-based-routes.html)

```sh
python refresh.py --output catalog.next.json --report catalog.review.json
```

Для стартовых карточек проверка сопоставляет два источника, для остальных сверяет контрольные суммы общих выгрузок и версии репозиториев поставщиков. Отчёт фиксирует новые версии, расхождения и недоступные источники. Плановая сборка сохраняет исчезнувшие из источников адреса для разбора модератором.

Плановый сбор объединяет принятые маршруты с актуальными списками RockBlack, impDomain и IPList для того же сервиса. Для ChatGPT используются RockBlack и impDomain. Генератор убирает дубли и сворачивает CIDR с сохранением точного покрытия. Общие выгрузки RockBlack и IPList проверяются при каждом запуске, для impDomain плановый сбор берёт до 80 сервисов за раз. Полный сбор можно запустить командой `python route_union.py --output catalog.next.json --report catalog.union.json`. Если увеличившийся BAT требует нескольких частей, они доступны рядом в карточке, а IP TXT остаётся единым.

Публичные API Cloudflare, Fastly, AWS, GitHub и Microsoft 365 дополнительно опрашиваются при каждом запуске обновления. Полный список Microsoft 365 загружается при изменении опубликованной версии относительно принятой. В `official_sources` отчёта сохраняются контрольная сумма ответа или проверенная версия Microsoft 365, число сетей и доменов в каждом наборе и готовая карточка-кандидат при изменении нормализованных записей. Доменные шаблоны, которые нельзя выразить в списке Keenetic, указываются отдельно. Понятные названия для кодов с `@` редактируются в `data/service_names.json`.

Для карточек без сетей `dns_routes.py` добавляет адреса, которые одновременно вернули Google Public DNS и Cloudflare DNS на один запрос A или AAAA. Сохраняются только отдельные публичные адреса `/32` и `/128`. BAT формируется из IPv4, единый IP TXT — из обоих семейств. DNS-снимок отмечен в карточке, поскольку адреса могут меняться и использоваться несколькими сайтами. Плановый запуск перепроверяет до 60 таких карточек по очереди и сохраняет расхождения в `dns_snapshots` для модерации. [Google Public DNS](https://developers.google.com/speed/public-dns/docs/doh/json) · [Cloudflare DNS](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-json/)

Связанные наборы из `data/service_groups.json` показываются одной карточкой с объединёнными доменами и сетями. Индивидуальные выгрузки доступны по прежним путям в зеркале и манифесте. Если сводный BAT превышает 1024 маршрута, на одной карточке доступны нумерованные части; IP TXT остаётся единым. В `manifest.json` поле `visible_counts` отражает число карточек на сайте, а `counts` — число всех наборов, включая индивидуальные выгрузки для существующих клиентов.

## GitHub и сайт

- В отдельном репозитории с основной веткой `main` включите GitHub Pages с источником GitHub Actions. Укажите собственный домен в настройках Pages, если используется свой адрес.
- Рабочий процесс проверки запускается при каждом pull request. Публикация активируется переменной репозитория `CATALOG_PUBLISH=true`. Задание работает каждые шесть часов. Ручной запуск публикует принятый снимок, а параметр `refresh_sources` включает проверку живых источников. Токену задания публикации нужны права записи в репозиторий и GitHub Pages.
- Ветка `catalog-data` хранит ту же проверенную сборку, что получает Pages. Для отдельного внешнего хостинга используйте этот комплект. При расхождениях задание сохраняет отчёт в ветке `catalog-review` и добавляет ссылку в итог запуска. Чтобы принять изменения, откройте pull request с соответствующим обновлением `data/catalog.json`.
- История ветки `catalog-data` сохраняет предыдущие комплекты. Точный выпуск можно определить по полю `version` в манифесте и контрольным суммам файлов.

У IPv6-маршрутов отдельное представление внутри общего CIDR-файла. BAT сохраняет IPv4-синтаксис. Поддержка конкретной версии прошивки подтверждается испытанием её штатного импорта. [Документация Keenetic](https://support.keenetic.com/carrier/kn-1711/en/15880-static-routing.html) · [Документация Netcraze](https://support.netcraze.ru/titan-se/nc-4210/ru/15880-static-routing.html) · [GitHub Pages](https://docs.github.com/en/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages)
