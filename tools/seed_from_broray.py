"""Reproduce the starting catalog from the reviewed BROray 3.5.12-r10 artifact."""

import argparse
import gzip
import ipaddress
import json
from pathlib import Path
import sys
from urllib.parse import quote, urlencode

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import catalog


PINS = {
    "APPROVED-CATALOG-INPUTS.json": "afe26a805414c8865ff8bc3e4444c03a1f8d46b5c605f6fd2a359dbf7706a7a5",
    "CANDIDATE-SOURCE-INVENTORY.json": "0b61aacf5c17baba74e06040189a00683b5cb2ed0afd23dbd6f2f4adc35e3d47",
    "bat-lifecycle/rootfs.gz": "19c97e549a4906925e58f6c446dd2df907603394206c616533a4893e1c77e407",
    "candidate-source/areas/routes/sources/web-bat-snapshots.json":
        "9dd722ebf9c2cf73dbd3ae5aab68965a271175a257242130549dbc1f94abae7c",
    "BAT-CATALOG-ACCEPTANCE.json": "95f7815a89bb9c3488c4021feedf390255f8661c1499228da8c08dc1442360b2",
}
PACKED_PREFIX = "home/claude/rockblack-vpn/ip-address/"
YOUTUBE_DOMAINS = "Global/Youtube/Youtube_domain"
YOUTUBE_SCOPED = {
    "youtube.com", "youtube-nocookie.com", "youtubekids.com", "youtu.be", "googlevideo.com", "ytimg.com",
    "youtubei.googleapis.com", "youtube.googleapis.com", "youtubeembeddedplayer.googleapis.com",
}
ROCK = "https://raw.githubusercontent.com/RockBlack-VPN/ip-address/"
IMPD = "https://impdomain.com/"
EMBED = {
    "service-github": ("github-meta-ipv4.bat", "https://api.github.com/meta", "github"),
    "service-ivi": ("ivi-ipv4-verified.bat", "", "rockblack"),
    "service-tuta": ("tuta-mail-ipv4-verified.bat", "", "rockblack"),
    "service-zoom": ("zoom-meetings-ipv4-verified.bat", "https://assets.zoom.us/docs/ipranges/ZoomMeetings.txt", "zoom"),
    "service-wechat": ("wechat-live-verified.bat", "", "rockblack"),
    "service-ok": ("ok-live-verified.bat", "", "rockblack"),
    "service-rosreestr": ("rosreestr-live-verified.bat", "", "rockblack"),
}
TELEGRAM_V6 = ("2001:b28:f23d::/48", "2001:b28:f23f::/48", "2001:67c:4e8::/48",
               "2001:b28:f23c::/48", "2a0a:f280::/32")
ALIASES = {"youtube": ["ютуб", "ютьюб"], "service-rutube": ["рутуб"],
           "telegram": ["телеграм", "тг"], "service-vk": ["вк", "vkontakte"],
           "service-gosuslugi": ["gosuslugi"], "service-zoom": ["зум"],
           "service-github": ["гитхаб"], "service-ivi": ["ivi"], "service-ok": ["ок"],
           "service-yandex": ["yandex"], "service-mos": ["мос ру"], "service-mail": ["мейл"],
           "service-nalog": ["фнс"], "service-rzd": ["ржд"], "netflix": ["нетфликс"],
           "service-twitch": ["твич"], "tiktok": ["тикток"], "service-discord": ["дискорд"]}

EDITORIAL = """
warehouse|Работа|Библиотека 3D-моделей для SketchUp
adobe|Работа|Графика, видео и облачные инструменты Adobe
anydesk|Работа|Удалённый доступ к компьютерам
autodesk|Работа|Проектирование, 3D и инженерные приложения
binance|Финансы|Криптовалютная биржа и кошелёк
chatgpt|ИИ|Чат и приложения OpenAI
claude|ИИ|Чат и рабочие инструменты Anthropic
discord|Общение|Голосовые и текстовые каналы
element|Общение|Мессенджер сети Matrix
envato|Работа|Шаблоны, графика и материалы для проектов
facebook|Общение|Публикации, сообщества и события
figma|Работа|Дизайн интерфейсов и совместное редактирование
gemini|ИИ|Google Gemini и AI Studio
github|Работа|Репозитории и совместная разработка
grok|ИИ|Чат и приложения xAI
hetzner|Сети|Облачные и выделенные серверы
instagram|Общение|Фото, истории и короткие видео
jetbrains|Работа|IDE и сервисы разработки
linkedin|Общение|Профессиональные связи и вакансии
manus|ИИ|Агент для исследовательских и рабочих задач
meta|Общение|Сервисы и общая инфраструктура Meta
netflix|Видео|Фильмы и сериалы
patreon|Медиа|Подписки на авторов и их материалы
pinterest|Медиа|Изображения, идеи и подборки
protonmail|Общение|Электронная почта Proton
qoder|ИИ|Редактор кода с ИИ
roblox|Игры|Игровая платформа и пользовательские миры
signal|Общение|Сообщения и звонки
snapchat|Общение|Сообщения, фото и истории
soundcloud|Медиа|Музыка и аудиозаписи
speedtest|Сети|Проверка скорости подключения
spotify|Медиа|Музыка и подкасты
telegram|Общение|Сообщения, звонки и медиафайлы
tiktok|Видео|Короткие видео
tor|Сети|Ресурсы проекта Tor
trae|ИИ|Инструменты разработки с ИИ
tuta|Общение|Электронная почта Tuta
twitch|Видео|Прямые трансляции
viber|Общение|Сообщения и звонки
wechat|Общение|Сообщения и сервисы WeChat
whatsapp|Общение|Переписка, звонки и группы
wikipedia|Справочники|Статьи онлайн-энциклопедии
windsurf|ИИ|Редактор кода с ИИ
x|Общение|Публикации и обсуждения в X
youtube|Видео|Видео, трансляции и видеоплееры
zoom|Общение|Видеовстречи и конференции
aeroflot|Транспорт|Авиабилеты и управление бронированием
vk|Общение|Сообщества и общение
gosuslugi|Госуслуги|Государственные услуги и личный кабинет
dzen|Медиа|Статьи, видео и каналы авторов
ivi|Видео|Онлайн-кинотеатр
kinopoisk|Видео|Фильмы, сериалы и оценки
mvd|Госуслуги|Информация и сервисы МВД
mos|Госуслуги|Городские услуги Москвы
ok|Общение|Знакомые, группы и сообщения
mail|Общение|Электронная почта Mail
rzd|Транспорт|Железнодорожные билеты и расписание
rosreestr|Госуслуги|Сведения о недвижимости
smotrim|Видео|Эфиры и передачи ВГТРК
sfr|Госуслуги|Пенсии, пособия и сервисы СФР
nalog|Госуслуги|Налоги и личный кабинет ФНС
yandex|Работа|Поиск и веб-сервисы Яндекса
keenetic|Сети|Сайт и поддержка Keenetic
kion|Видео|Фильмы, сериалы и телеканалы
okko|Видео|Онлайн-кинотеатр и трансляции
premier|Видео|Сериалы, фильмы и передачи
rockblack|Сети|Сайт и сервисы RockBlack
rutube|Видео|Видео, эфиры и каналы
viju|Видео|Фильмы, сериалы и телеканалы
wink|Видео|Онлайн-кинотеатр и телевидение
"""


def read_packed_routes(path, wanted):
    results = {}
    with gzip.open(path, "rb") as stream:
        while True:
            header = stream.read(110)
            if len(header) != 110 or header[:6] != b"070701":
                raise ValueError("Неподдерживаемый формат снимка")
            size, name_size = int(header[54:62], 16), int(header[94:102], 16)
            name = stream.read(name_size)[:-1].decode("utf-8")
            stream.read((-110 - name_size) % 4)
            if name == "TRAILER!!!":
                break
            if name in wanted:
                results[name] = stream.read(size)
                stream.read((-size) % 4)
            else:
                stream.seek(size + (-size) % 4, 1)
    if results.keys() != wanted:
        raise ValueError("В исходном снимке отсутствует файл маршрутов")
    return results


def source(provider, url, data):
    return {"provider": provider, "url": url, "sha256": catalog.sha256(data)}


def corroborated(primary, secondary):
    return {a if a.subnet_of(b) else b for a in primary for b in secondary if a.overlaps(b)}


def make_seed(stage, telegram_path):
    for path, digest in PINS.items():
        if catalog.sha256((stage / path).read_bytes()) != digest:
            raise ValueError(f"Контрольная сумма исходного файла не совпала: {path}")
    accepted = json.loads((stage / "APPROVED-CATALOG-INPUTS.json").read_bytes())
    directory = stage / "candidate-source/areas/routes/sources"
    inventory = json.loads((stage / "CANDIDATE-SOURCE-INVENTORY.json").read_bytes())["files"]

    def embedded(filename):
        body = (directory / filename).read_bytes()
        if catalog.sha256(body) != inventory["areas/routes/sources/" + filename]:
            raise ValueError(f"Файл отличается от замороженного исходника: {filename}")
        return body

    snapshots = json.loads((directory / "web-bat-snapshots.json").read_bytes())
    commit = accepted["rockblackCommit"]
    needed = {PACKED_PREFIX + item["primary"] for item in accepted["services"]
              if item["id"] not in snapshots and item["id"] not in EMBED}
    needed.add(PACKED_PREFIX + YOUTUBE_DOMAINS)
    packed = read_packed_routes(stage / "bat-lifecycle/rootfs.gz", needed)
    editorial = {key: (category, description) for key, category, description in
                 (line.split("|", 2) for line in EDITORIAL.strip().splitlines())}
    output = {"schema": 1, "approved_roster": {region: [] for region in catalog.REGIONS}, "services": []}
    for item in accepted["services"]:
        card_id = item["id"]
        slug = card_id.removeprefix("service-")
        domain = item["imp"]
        region = "russian" if item["russian"] else "foreign"
        category, description = editorial[slug]
        domains = set(item["hosts"])
        rock_url = (ROCK + commit + "/" + quote(item["primary"], safe="/") if item["primary"]
                    else "https://rockbl.info/resolve/?" + urlencode(
                        {"format": "bat", "data": "ip4", "domains": ",".join(item["hosts"])}))
        imp_url = IMPD + "services/" + quote(domain)
        if card_id in snapshots:
            snapshot = snapshots[card_id]
            networks = {ipaddress.IPv4Network(address) for address in snapshot["ipv4"]}
            refs = [{"provider": provider, **snapshot[key]} for provider, key in
                    (("rockblack", "rockBlack"), ("impdomain", "impDomain"))]
            rock_url = snapshot["rockBlack"]["url"]
        else:
            second = embedded(f"impdomain-{slug}-verified.bat")
            if card_id in EMBED:
                filename, url, provider = EMBED[card_id]
                first = embedded(filename)
                networks = catalog.parse_bat(first)
            else:
                first = packed[PACKED_PREFIX + item["primary"]]
                url, provider = rock_url, "rockblack"
                networks = corroborated(catalog.parse_bat(first), catalog.parse_bat(second))
            refs = [source(provider, url or rock_url, first), source("impdomain", imp_url, second)]
        prefixes = {str(network) for network in catalog.public_only(networks)}
        if card_id == "youtube":
            raw = packed[PACKED_PREFIX + YOUTUBE_DOMAINS]
            if not YOUTUBE_SCOPED <= set(raw.decode("utf-8-sig").splitlines()):
                raise ValueError("Доменные имена YouTube отличаются от проверенного снимка")
            domains.update(YOUTUBE_SCOPED)
            refs.append(source("rockblack", ROCK + commit + "/" + YOUTUBE_DOMAINS, raw))
        if card_id == "service-zoom":
            domains.add("zoom.us")
        if card_id == "telegram":
            raw = telegram_path.read_bytes()
            if not set(TELEGRAM_V6) <= set(raw.decode("ascii").splitlines()):
                raise ValueError("Список Telegram отличается от проверенного источника")
            prefixes.update(TELEGRAM_V6)
            refs.append(source("telegram", "https://core.telegram.org/resources/cidr.txt", raw))
        output["approved_roster"][region].append(card_id)
        output["services"].append({
            "id": card_id, "slug": slug, "region": region, "name": item["name"],
            "stem": {"youtube": "YouTube", "rutube": "RUTUBE", "github": "GitHub",
                     "telegram": "Telegram"}.get(slug, slug),
            "description": description, "category": category, "aliases": ALIASES.get(card_id, []),
            "domains": sorted(domains), "prefixes": [str(net) for net in catalog.canonical_networks(prefixes)],
            "updated": "2026-12-07", "sources": refs,
            "watch": [rock_url.replace("/" + commit + "/", "/main/"),
                      IMPD + "api/v1/services/" + quote(domain) + "/data/cidr4?format=keenetic_bat&download=1"],
        })
    return catalog.validate(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path)
    parser.add_argument("telegram", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    result = make_seed(args.artifact, args.telegram)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("xb") as file:
        file.write(catalog.json_bytes(result))
