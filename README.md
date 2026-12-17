# Clubflare

هسته‌ی بدون رابط گرافیکی: `برنامه ← SOCKS5 محلی ← Worker حساب خودت ← اینترنت`

## ۱. ساخت Worker (هر کاربر یک بار)
1. حساب Cloudflare بساز و یک بار بخش Workers را باز کن تا زیردامنه‌ی `workers.dev` ساخته شود.
2. از My Profile → API Tokens با قالب **Edit Cloudflare Workers** یک توکن بساز.
3. اجرا کن:

سپس برنامه درخواست `POST /deploy` را می‌فرستد (پایین).

## ۲. اجرا
```sh
CLUBFLARE_API_TOKEN=یک-رمز-تصادفی ./clubflare -config clubflare.json
```
SOCKS5 روی `127.0.0.1:1819` و API روی `127.0.0.1:1820` است.

## API (هدر: `Authorization: Bearer <رمز>`)
| درخواست | کار |
| --- | --- |
| `GET /config` | همه‌ی حساب‌ها و حساب فعال |
| `POST /deploy` با `{"profile":"home","account_id":"..","api_token":".."}` | ساخت Worker و ذخیره‌ی حساب |
| `PUT /profiles/{name}` | افزودن یا جایگزینی کامل تنظیمات |
| `POST /active/{name}` | تغییر حساب فعال |
| `DELETE /profiles/{name}` | حذف حساب از برنامه (Worker روی Cloudflare می‌ماند) |

تنظیمات هر حساب:
```json
{"host":"name.sub.workers.dev","uuid":"...","clean_ips":["IP"],"exits":{"de":"PROXYIP"},"exit":"","fragment":true}
```
تغییرها برای اتصال‌های جدید بدون ری‌استارت اعمال می‌شوند.
`exits` فقط خروجی سایت‌های پشت Cloudflare را عوض می‌کند.
اگر `workers.dev` فیلتر بود، دامنه‌ی شخصی را در `host` بنویس.

## استفاده در برنامه
باینری را اجرا کن، منتظر `READY` بمان و ترافیک TUN را به پورت SOCKS5 بده (همان کاری که با Aether می‌کنی).
- برنامه‌ی خودت را از VPN مستثنا کن تا حلقه ایجاد نشود.
- Android: باینری را به اسم `libclubflare.so` در `jniLibs` بگذار و `clean_ips` را حتماً پر کن (DNS داخلی Go روی اندروید کار نمی‌کند).

## محدودیت‌ها
- فقط TCP (بدون UDP و QUIC)؛ DNS را از طریق TCP یا DoH بفرست.
- iOS هنوز پشتیبانی نمی‌شود.
- استفاده از Worker به عنوان پروکسی ممکن است خلاف قوانین Cloudflare باشد و حساب مسدود شود.

## ساخت
`./build.sh` خروجی‌ها را در `dist/` می‌سازد.
