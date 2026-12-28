import unittest
from datetime import datetime

from log_analiz import analiz, oku

SIMDI = datetime(2026, 12, 28)


def ssh(saat, mesaj):
    return f"Dec 27 {saat} sunucu sshd[1]: {mesaj}"


def hata(saat, ad="root", ip="203.0.113.9"):
    return ssh(saat, f"Failed password for {ad} from {ip} port 4000 ssh2")


def turler(satirlar, **ayar):
    s, w, _ = oku(satirlar, SIMDI)
    return [b.tur for b in analiz(s, w, **ayar)]


class Testler(unittest.TestCase):
    def test_kaba_kuvvet(self):
        self.assertEqual(turler([hata(f"10:00:0{i}") for i in range(5)]), ["kaba kuvvet"])

    def test_yavas_denemeler_uyari_vermez(self):
        self.assertEqual(turler([hata(f"1{i}:00:00") for i in range(5)]), [])

    def test_tekrar_satiri_sayilir(self):
        satir = ssh("10:00:00", "message repeated 5 times: [ Failed password for root from 203.0.113.9 port 1 ssh2]")
        self.assertEqual(turler([satir]), ["kaba kuvvet"])

    def test_saldiridan_sonra_giris_kritik(self):
        giris = ssh("10:01:00", "Accepted password for root from 203.0.113.9 port 4000 ssh2")
        self.assertIn("hesap ele geçirilmiş olabilir", turler([hata(f"10:00:0{i}") for i in range(5)] + [giris]))

    def test_sahte_ip_iceren_kullanici_adi(self):
        s, _, _ = oku([hata("10:00:00", ad="invalid user x from 1.1.1.1 port 22")], SIMDI)
        self.assertEqual(s[0][3], "203.0.113.9")

    def test_yil_gecisi(self):
        s, _, _ = oku([hata("10:00:00")], datetime(2027, 1, 2))
        self.assertEqual(s[0][0].year, 2026)

    def test_cift_kodlanmis_dizin_atlama(self):
        satir = '198.51.100.7 - - [27/Dec/2026:10:00:00 +0300] "GET /?f=%252e%252e%252fetc HTTP/1.1" 200 5'
        self.assertEqual(turler([satir]), ["dizin atlama"])

    def test_normal_istek_temiz(self):
        satir = '198.51.100.7 - - [27/Dec/2026:10:00:00 +0300] "GET /urunler?q=select HTTP/1.1" 200 5'
        self.assertEqual(turler([satir]), [])


if __name__ == "__main__":
    unittest.main()
