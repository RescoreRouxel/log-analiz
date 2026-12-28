"""SSH ve web sunucusu loglarında saldırı izi arar.

Kullanım: python log_analiz.py ornek/auth.log ornek/access.log
"""
import argparse
import json
import re
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from urllib.parse import unquote_plus

SSH = re.compile(r"^(\w{3}\s+\d+ [\d:]{8}|\d{4}-\d\d-\d\dT\S+) \S+ sshd(?:-session)?\[\d+\]: (.*)")
TEKRAR = re.compile(r"^message repeated (\d+) times: \[ (.*)\]$")
# Kullanıcı adını saldırgan seçer ve içine " from 1.2.3.4" yazabilir.
# Açgözlü (.*) sayesinde her zaman satırın sonundaki gerçek IP alınır.
GIRIS = re.compile(r"^(Failed|Accepted) \S+ for (?:invalid user )?(.*) from (\S+) port \d+")
WEB = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3})')

SALDIRI_KALIPLARI = {
    "dizin atlama": re.compile(r"\.\./|/etc/passwd", re.I),
    "SQL enjeksiyonu": re.compile(r"union\s+(all\s+)?select|'\s*or\s+['\d]", re.I),
    "XSS": re.compile(r"<script|onerror\s*=", re.I),
    "gizli dosya arama": re.compile(r"/\.(env|git)\b|/wp-login|/phpmyadmin", re.I),
}
SEVIYELER = ["KRITIK", "YUKSEK", "ORTA"]


@dataclass
class Bulgu:
    seviye: str
    ip: str
    tur: str
    detay: str
    zaman: str


def temizle(metin):
    """Logdaki kontrol karakterleri terminale komut gönderemesin."""
    return "".join(c if c.isprintable() else "?" for c in metin)[:80]


def ssh_zamani(metin, simdi):
    if metin[0].isdigit():
        return datetime.fromisoformat(metin.replace("Z", "+00:00")).replace(tzinfo=None)
    # Klasik syslog yılı yazmaz: gelecekte kalmayan en yakın yılı seç.
    for yil in range(simdi.year, simdi.year - 5, -1):
        try:
            zaman = datetime.strptime(f"{yil} {metin}", "%Y %b %d %H:%M:%S")
        except ValueError:  # 29 Şubat, artık olmayan yıl
            continue
        if zaman <= simdi + timedelta(days=1):
            return zaman
    raise ValueError(metin)


def oku(satirlar, simdi=None):
    """Satırları (ssh olayları, web olayları, tanınmayan sayısı) olarak ayırır."""
    simdi = simdi or datetime.now()
    ssh, web, atlanan = [], [], 0
    for satir in satirlar:
        satir = satir.rstrip("\n")
        try:
            if m := SSH.match(satir):
                zaman, mesaj, adet = ssh_zamani(m[1], simdi), m[2], 1
                if t := TEKRAR.match(mesaj):
                    adet, mesaj = min(int(t[1]), 10_000), t[2]
                if g := GIRIS.match(mesaj):
                    ssh += [(zaman, g[1] == "Accepted", g[2], g[3])] * adet
            elif m := WEB.match(satir):
                zaman = datetime.strptime(m[2], "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
                web.append((zaman, m[1], m[4], int(m[5])))
            elif satir.strip():
                atlanan += 1
        except ValueError:
            atlanan += 1
    return ssh, web, atlanan


def en_yogun(zamanlar, pencere):
    """Kayan pencere: verilen süreye sığan en fazla olay sayısı ve başlangıcı."""
    zamanlar = sorted(zamanlar)
    en_iyi, bas, sol = 0, None, 0
    for sag, zaman in enumerate(zamanlar):
        while zaman - zamanlar[sol] > pencere:
            sol += 1
        if sag - sol + 1 > en_iyi:
            en_iyi, bas = sag - sol + 1, zamanlar[sol]
    return en_iyi, bas


def analiz(ssh, web, esik=5, dakika=5):
    pencere, bulgular = timedelta(minutes=dakika), []

    def ekle(seviye, ip, tur, detay, zaman):
        bulgular.append(Bulgu(seviye, temizle(ip), tur, temizle(detay), f"{zaman:%d.%m.%Y %H:%M}"))

    hatalar = defaultdict(list)
    for zaman, basarili, kullanici, ip in ssh:
        if not basarili:
            hatalar[ip].append((zaman, kullanici))
    for ip, liste in hatalar.items():
        sayi, bas = en_yogun([z for z, _ in liste], pencere)
        if sayi >= esik:
            ekle("YUKSEK", ip, "kaba kuvvet", f"{dakika} dakikada {sayi} hatalı giriş", bas)
        adlar = {k for _, k in liste}
        if len(adlar) >= esik:
            ekle("ORTA", ip, "kullanıcı adı tarama", f"{len(adlar)} farklı ad denendi", liste[0][0])
    for zaman, basarili, kullanici, ip in ssh:
        onceki = sum(zaman - pencere <= z <= zaman for z, _ in hatalar.get(ip, []))
        if basarili and onceki >= esik:
            ekle("KRITIK", ip, "hesap ele geçirilmiş olabilir",
                 f"{onceki} hatadan sonra '{kullanici}' girişi başarılı", zaman)

    bulunamayan, saldirilar = defaultdict(list), defaultdict(list)
    for zaman, ip, yol, kod in web:
        if kod == 404:
            bulunamayan[ip].append(zaman)
        acik = unquote_plus(unquote_plus(yol))  # çift kodlanmış saldırıları da yakala
        for tur, kalip in SALDIRI_KALIPLARI.items():
            if kalip.search(acik):
                saldirilar[ip, tur].append((zaman, acik, kod))
    for ip, zamanlar in bulunamayan.items():
        sayi, bas = en_yogun(zamanlar, pencere)
        if sayi >= esik * 2:
            ekle("ORTA", ip, "site tarama", f"{dakika} dakikada {sayi} adet 404", bas)
    for (ip, tur), liste in saldirilar.items():
        # 200 dönen istek işe yaramış olabilir, önce ona bakılmalı.
        zaman, yol, kod = next((x for x in liste if x[2] == 200), liste[0])
        ekle("YUKSEK" if kod == 200 else "ORTA", ip, tur, f"{len(liste)} istek, HTTP {kod}: {yol}", zaman)

    return sorted(bulgular, key=lambda b: (SEVIYELER.index(b.seviye), b.ip))


def main():
    p = argparse.ArgumentParser(description="SSH ve web loglarında saldırı izi arar.")
    p.add_argument("dosyalar", nargs="+")
    p.add_argument("--esik", type=int, default=5, help="kaç denemeden sonra uyarsın (varsayılan 5)")
    p.add_argument("--dakika", type=int, default=5, help="zaman penceresi (varsayılan 5)")
    p.add_argument("--json", action="store_true", help="sonucu JSON olarak yaz")
    a = p.parse_args()
    if a.esik < 1 or a.dakika < 1:
        p.error("--esik ve --dakika en az 1 olmalı")

    ssh, web, atlanan = [], [], 0
    for ad in a.dosyalar:
        try:
            with open(ad, encoding="utf-8", errors="replace") as f:
                s, w, n = oku(f)
        except OSError as hata:
            sys.exit(f"{ad} okunamadı: {hata.strerror}")
        ssh, web, atlanan = ssh + s, web + w, atlanan + n
    bulgular = analiz(ssh, web, a.esik, a.dakika)

    if a.json:
        print(json.dumps([asdict(b) for b in bulgular], ensure_ascii=False, indent=2))
        return
    print(f"{len(ssh)} SSH girişi, {len(web)} web isteği incelendi, {atlanan} satır tanınmadı.\n")
    for b in bulgular:
        print(f"{b.seviye:<7} {b.ip:<15} {b.zaman}  {b.tur}\n        {b.detay}")
    if not bulgular:
        print("Şüpheli bir şey bulunamadı.")


if __name__ == "__main__":
    main()
