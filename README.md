# Clubflare

هسته‌ی بدون رابط گرافیکی: `برنامه ← SOCKS5 محلی ← Worker حساب خودت ← اینترنت`

## ۱. ساخت Worker (هر کاربر یک بار)
1. حساب Cloudflare بساز و یک بار بخش Workers را باز کن تا زیردامنه‌ی `workers.dev` ساخته شود.
2. از My Profile → API Tokens با قالب **Edit Cloudflare Workers** یک توکن بساز.
3. اجرا کن:

```sh
CF_API_TOKEN=... CF_ACCOUNT_ID=... ./clubflare deploy
```

## ۲. اتصال
```sh
./clubflare -config clubflare.json      # خط READY یعنی پورت محلی آماده است
./clubflare -config clubflare.json -exit de
```

## تنظیمات
```json
{
  "listen": "127.0.0.1:1819",
  "host": "name.sub.workers.dev",
  "uuid": "...",
  "clean_ips": ["IP تمیز اول", "IP تمیز دوم"],
  "exits": { "de": "PROXYIP آلمان", "nl": "PROXYIP هلند" },
  "exit": "",
  "fragment": true
}
```
- `clean_ips`: نقطه‌ی ورود به Cloudflare. به ترتیب امتحان می‌شوند؛ روی اینترنت خودت تست کن.
- `exits`: فقط خروجی سایت‌هایی را عوض می‌کند که پشت Cloudflare هستند. خروجی بقیه‌ی سایت‌ها را Cloudflare تعیین می‌کند.
- `host`: اگر `workers.dev` فیلتر بود، دامنه‌ی شخصی را به Worker وصل کن و اینجا بنویس.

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
