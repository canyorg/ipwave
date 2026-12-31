"""Finds the website behind an address that many sites could share.

Cloudflare and others stand in front of websites, so the address alone only says
"Cloudflare". Here popular sites are looked up in the DNS, and their addresses are
compared with the ones in use. Nothing is sent anywhere except these DNS lookups,
which are always the same list, whatever the user has open.
"""
from __future__ import annotations

import ipaddress
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor

MAX_AGE = 3 * 3600        # seconds; large sites move their addresses now and then

POPULAR = """
chatgpt.com openai.com auth.openai.com api.openai.com platform.openai.com sora.com
claude.ai anthropic.com api.anthropic.com console.anthropic.com platform.claude.com claude.com
perplexity.ai www.perplexity.ai gemini.google.com grok.com x.ai mistral.ai chat.mistral.ai deepseek.com chat.deepseek.com
huggingface.co midjourney.com www.midjourney.com character.ai poe.com suno.com elevenlabs.io cursor.com api2.cursor.sh
discord.com gateway.discord.gg cdn.discordapp.com media.discordapp.net discord.gg
reddit.com www.reddit.com i.redd.it preview.redd.it gql.reddit.com
x.com api.x.com twitter.com abs.twimg.com pbs.twimg.com video.twimg.com
medium.com quora.com www.quora.com pinterest.com www.pinterest.com i.pinimg.com tumblr.com
tiktok.com www.tiktok.com linkedin.com www.linkedin.com static.licdn.com media.licdn.com
signal.org chat.signal.org web.telegram.org web.whatsapp.com slack.com app.slack.com wss-primary.slack.com
zoom.us us04web.zoom.us teams.microsoft.com
tinder.com api.gotinder.com images-ssl.gotinder.com hinge.co bumble.com okcupid.com badoo.com
github.com api.github.com raw.githubusercontent.com objects.githubusercontent.com github.githubassets.com
avatars.githubusercontent.com gitlab.com bitbucket.org stackoverflow.com stackexchange.com serverfault.com superuser.com
npmjs.com www.npmjs.com registry.npmjs.org pypi.org files.pythonhosted.org crates.io static.crates.io rubygems.org
docker.com hub.docker.com registry-1.docker.io production.cloudflare.docker.com quay.io ghcr.io
vercel.com netlify.com app.netlify.com heroku.com digitalocean.com cloud.digitalocean.com render.com fly.io
dash.cloudflare.com cloudflare.com www.cloudflare.com challenges.cloudflare.com cdnjs.cloudflare.com
cdn.jsdelivr.net unpkg.com speed.cloudflare.com one.one.one.one
notion.so www.notion.so notion.com figma.com www.figma.com canva.com www.canva.com miro.com trello.com
atlassian.com asana.com app.asana.com linear.app airtable.com clickup.com monday.com dropbox.com www.dropbox.com
grammarly.com deepl.com www.deepl.com duolingo.com www.duolingo.com quizlet.com coursera.org www.coursera.org udemy.com
www.udemy.com edx.org khanacademy.org www.khanacademy.org codecademy.com leetcode.com
tryhackme.com hackthebox.com app.hackthebox.com academy.hackthebox.com labs.hackthebox.com hackerone.com
bugcrowd.com portswigger.net exploit-db.com www.exploit-db.com virustotal.com www.virustotal.com shodan.io www.shodan.io
kali.org http.kali.org abuseipdb.com www.abuseipdb.com any.run app.any.run
netflix.com www.netflix.com open.spotify.com spotify.com api.spotify.com i.scdn.co audio-ak-spotify-com.akamaized.net
twitch.tv www.twitch.tv static.twitchcdn.net gql.twitch.tv kick.com vimeo.com player.vimeo.com soundcloud.com dailymotion.com
disneyplus.com www.disneyplus.com primevideo.com www.primevideo.com max.com deezer.com crunchyroll.com www.crunchyroll.com
imdb.com www.imdb.com rottentomatoes.com letterboxd.com
store.steampowered.com steamcommunity.com epicgames.com www.epicgames.com roblox.com www.roblox.com
riotgames.com ea.com www.ea.com ubisoft.com playstation.com www.playstation.com nexusmods.com www.nexusmods.com
amazon.com www.amazon.com amazon.de www.amazon.de ebay.com www.ebay.com ebay.de www.ebay.de aliexpress.com temu.com
www.temu.com shein.com etsy.com www.etsy.com shopify.com cdn.shopify.com zalando.de www.zalando.de otto.de
kleinanzeigen.de www.kleinanzeigen.de immobilienscout24.de www.immobilienscout24.de wg-gesucht.de www.wg-gesucht.de
idealo.de www.idealo.de mediamarkt.de www.mediamarkt.de ikea.com www.ikea.com lidl.de www.lidl.de
trendyol.com www.trendyol.com cdn.dsmcdn.com hepsiburada.com www.hepsiburada.com n11.com sahibinden.com www.sahibinden.com
getir.com yemeksepeti.com eksisozluk.com hurriyet.com.tr www.hurriyet.com.tr milliyet.com.tr sozcu.com.tr
www.sozcu.com.tr ntv.com.tr www.ntv.com.tr
paypal.com www.paypal.com stripe.com js.stripe.com api.stripe.com klarna.com www.klarna.com revolut.com wise.com n26.com
binance.com www.binance.com coinbase.com www.coinbase.com kraken.com www.kraken.com mexc.com www.mexc.com
futures.mexc.com gate.io www.gate.io gate.com www.gate.com bybit.com www.bybit.com okx.com www.okx.com kucoin.com
www.kucoin.com bitget.com www.bitget.com coinmarketcap.com coingecko.com www.coingecko.com
tradingview.com www.tradingview.com data.tradingview.com dexscreener.com etherscan.io metamask.io
booking.com www.booking.com airbnb.com www.airbnb.com tripadvisor.com skyscanner.net ryanair.com www.ryanair.com
bahn.de www.bahn.de int.bahn.de uber.com www.uber.com bolt.eu flixbus.de
indeed.com www.indeed.com de.indeed.com stepstone.de www.stepstone.de xing.com www.xing.com glassdoor.com www.glassdoor.com
wikipedia.org www.wikipedia.org archive.org nytimes.com www.nytimes.com bbc.com www.bbc.com cnn.com theguardian.com
www.theguardian.com spiegel.de www.spiegel.de zeit.de www.zeit.de bild.de www.bild.de heise.de t-online.de
brave.com search.brave.com go-updater.brave.com brave-core-ext.s3.brave.com variations.brave.com p3a.brave.com
mozilla.org www.mozilla.org addons.mozilla.org firefox.settings.services.mozilla.com push.services.mozilla.com
duckduckgo.com ecosia.org www.ecosia.org startpage.com
nordvpn.com api.nordvpn.com nordaccount.com protonvpn.com proton.me mail.proton.me mullvad.net surfshark.com expressvpn.com
flathub.org dl.flathub.org fedoraproject.org mirrors.fedoraproject.org cdn.fwupd.org odrs.gnome.org extensions.gnome.org
archlinux.org debian.org deb.debian.org security.debian.org ubuntu.com archive.ubuntu.com launchpad.net snapcraft.io
api.snapcraft.io
""".split()


def lookup(name: str) -> list[str]:
    try:
        return sorted({a[4][0] for a in socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM)})
    except (OSError, UnicodeError):
        return []


def short(name: str) -> str:
    return name.removeprefix("www.")


class SiteMap:
    def __init__(self, names=POPULAR, resolve=lookup, clock=time.monotonic):
        self._names, self._resolve, self._clock = names, resolve, clock
        self._map: dict[str, list[str]] = {}
        self._seen: dict[str, list[str]] = {}        # from the browser's own log: certain, not guessed
        self._due, self._busy, self._lock = 0.0, False, threading.Lock()

    @property
    def ready(self) -> bool:
        return bool(self._map)

    def expire(self):
        """After a network change other DNS servers may give other addresses."""
        self._due = 0.0

    def refresh(self, wait=False):
        """Looks the list up again when it is old, in the background."""
        with self._lock:
            if self._busy or self._clock() < self._due:
                return
            self._busy = True
        work = threading.Thread(target=self._work, daemon=True)
        work.start()
        if wait:
            work.join()

    def _work(self):
        found: dict[str, list[str]] = {}
        try:
            with ThreadPoolExecutor(8) as pool:
                for name, ips in zip(self._names, pool.map(self._resolve, self._names)):
                    for ip in ips:
                        try:
                            a = ipaddress.ip_address(ip.split("%")[0])
                        except ValueError:
                            continue
                        # 0.0.0.0 and the like: the site is blocked here
                        if not (a.is_loopback or a.is_unspecified):
                            found.setdefault(str(a), []).append(short(name))
        finally:
            if found:                                 # offline: keep what is known
                old, self._map = self._map, found
                if len(found) < len(old) / 2:
                    self._map = {**old, **found}
            self._due = self._clock() + (MAX_AGE if found else 60)
            self._busy = False

    def learn(self, seen: dict[str, list[str]]):
        self._seen = seen

    def seen(self, ip: str) -> list[str]:
        return self._seen.get(ip, [])

    def find(self, ip: str) -> list[str]:
        """Sites with exactly this address, main domains first."""
        if ip in self._seen:
            return self._seen[ip]
        names = self._map.get(ip, [])
        return sorted(dict.fromkeys(names), key=lambda n: n.count("."))
