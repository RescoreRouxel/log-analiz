# log-analiz

SSH ve web sunucusu loglarını okuyup saldırı izlerini önem sırasına göre listeler. Sadece Python 3.9+ ister, ek paket kurmaz.

## Kullanım

```bash
python log_analiz.py ornek/auth.log ornek/access.log
```

```text
KRITIK  203.0.113.44    27.12.2026 03:13  hesap ele geçirilmiş olabilir
        12 hatadan sonra 'root' girişi başarılı
YUKSEK  198.51.100.77   27.12.2026 11:02  dizin atlama
        1 istek, HTTP 200: /indir?dosya=../../etc/passwd
ORTA    198.51.100.23   27.12.2026 04:01  kullanıcı adı tarama
        5 farklı ad denendi
```

Çıktının bir kısmı. `ornek/` içindeki loglar elle hazırlandı, gerçek bir sunucuya ait değil.

| Seçenek | Ne yapar |
| --- | --- |
| `--esik 10` | Kaç denemeden sonra uyaracağını belirler (varsayılan 5) |
| `--dakika 15` | Denemelerin sayılacağı zaman aralığı (varsayılan 5) |
| `--json` | Sonucu başka programların okuyabileceği biçimde yazar |

## Neleri bulur

- **Kaba kuvvet:** kısa sürede çok sayıda hatalı SSH girişi
- **Ele geçirilmiş hesap:** hatalı denemelerin ardından gelen başarılı giriş
- **Kullanıcı adı tarama:** aynı IP'nin çok sayıda farklı ad denemesi
- **Web saldırıları:** dizin atlama, SQL enjeksiyonu, XSS, gizli dosya arama ve 404 taraması

## Sınırları

Desenlere bakar, bu yüzden yanlış alarm verebilir ve yeni saldırı türlerini kaçırabilir. Çok sayıda IP'ye yayılmış yavaş saldırıları bulamaz. Bulguyu kanıt değil, bakılması gereken yer olarak düşünün.

## Testler

```bash
python -m unittest
```
