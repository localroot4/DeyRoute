# Join کردن Node

<div dir="rtl">

[English](../en/join.md) · [فهرست](index.md)

Node همان سرور خارج است که سرویس VPN واقعی شما روی آن اجرا می‌شود. Join یعنی یک بار Node را به Hub معرفی کنیم؛ از آن به بعد Node یک اتصال رمزنگاری‌شده کنترل به Hub نگه می‌دارد و هر کاری Hub بخواهد انجام می‌دهد (نصب بک‌اند، روشن و خاموش کردن ترنسپورت، اجرای پروب). Hub هیچ‌وقت برای کنترل به Node وصل نمی‌شود و هیچ‌جا از SSH استفاده نمی‌شود.

## ۱. گرفتن Join command روی Hub

```bash
deyroute node join-command
```

خروجی خط فرمان:

```text
Run this command on the new node (one node per command, valid until 12:15, 15m):

bash <(curl -fsSL https://github.com/localroot4/DeyRoute/releases/download/v1.0.0/install.sh) join 'dey://TOKEN@5.6.7.8:44433#sha256:…' --version 1.0.0
```

در منو، `3) Nodes` ← `1) Show join command` همین خط را روی یک صفحه ساده نشان می‌دهد تا کامل کپی شود (Enter شما را به منو برمی‌گرداند):

```text
 Run this one line on the new node (as root):

bash <(curl -fsSL https://github.com/localroot4/DeyRoute/releases/download/v1.0.0/install.sh) join 'dey://TOKEN@5.6.7.8:44433#sha256:…' --version 1.0.0

 Single use; expires at 12:15:00 (in 15 minutes). Press r for a new command.

 Copy the whole line above, then press Enter to return to the menu.
```

بعد از برگشت به منو، `r` یک دستور تازه می‌سازد.

- لینک داخل دستور این شکل را دارد: `dey://TOKEN@HUB_IP:CONTROL_PORT#CA_FINGERPRINT`. کل خط را کپی کنید و چیزی از آن را عوض نکنید.
- هر Join command **یک‌بارمصرف** است: هر دستور فقط یک Node را وصل می‌کند. برای هر Node یک دستور تازه بسازید.
- اعتبارش ۱۵ دقیقه است. برای زمان بیشتر از `--ttl` استفاده کنید، از `1m` تا `24h`: `deyroute node join-command --ttl 1h`.
- `--version` باعث می‌شود Node همان نسخه‌ای را نصب کند که روی Hub است. بدون آن نصب‌کننده جدیدترین نسخه را نصب می‌کرد و Hubی که major.minor قدیمی‌تری دارد نمی‌توانست از آن Node استفاده کند (`DEY-N004`). نصاب داخل خط هم مال همان نسخه است (`…/releases/download/v<version>/install.sh`)، نه جدیدترین نصاب. اگر روی Hub بیلد توسعه (`dev`) نصب باشد، هیچ نسخه‌ای تعیین نمی‌شود و جدیدترین نصاب استفاده می‌شود.
- اگر Hub با `DEYROUTE_MIRROR` راه‌اندازی شده باشد، دستور نصاب را از همان Mirror دانلود می‌کند (`<mirror>/v<version>/install.sh`).
- اگر نسخه Hub دیگر منتشرشده نباشد (مثلاً یک بیلد توسعه قدیمی که حذف شده؛ صفحه [آپدیت و حذف](update-uninstall.md)، بخش «کدام نسخه‌ها در دسترس می‌مانند»)، خط نمی‌تواند نصاب را دانلود کند (`curl: (22) The requested URL returned error: 404`) و چیزی نصب نمی‌شود. Hub را آپدیت کنید (`deyroute update`) و یک Join command تازه بسازید.

### باطل کردن Join commandهای مصرف‌نشده

یک Join command مصرف‌نشده پنجره Join را تا وقت انقضایش باز نگه می‌دارد (پورت کنترل اتصال از هر آدرسی را می‌پذیرد)، حتی بعد از یک Join ناموفق یا وقتی خط را اشتباهی جایی فرستاده‌اید. همه Join commandهای مصرف‌نشده را یک‌جا باطل کنید:

```bash
deyroute node join-revoke
```

```text
Join tokens revoked: 1. The join window is closed: the control port is restricted to the nodes (@nodes) again.
```

- Hub فایروال را قبل از تمام شدن دستور اعمال می‌کند: پورت کنترل همان لحظه فقط برای Nodeهای وصل‌شده باز است، نه وقتی توکن منقضی شود.
- Nodeی که یک دستور باطل‌شده را اجرا کند `DEY-N001` می‌گیرد. با `deyroute node join-command` یک دستور تازه بسازید.
- این دستور هیچ فلگی ندارد: همیشه همه Join commandهای مصرف‌نشده را باطل می‌کند. با `--json` این را چاپ می‌کند: `{"schema": 1, "ok": true, "revoked": 1}` (`revoked` تعداد توکن‌های منقضی‌نشده است؛ اگر توکنی نبود `0`).
- Hub رویداد `join_tokens_revoked` را ثبت می‌کند.

### راه‌اندازی Hub بدون Join command

`deyroute setup` با یک Join command تمام می‌شود، پس بعد از هر راه‌اندازی Hub پنجره Join برای ۱۵ دقیقه باز است. اتوماسیونی که بعداً Join command کوتاه خودش را می‌سازد می‌تواند این را رد کند:

```bash
deyroute setup --role hub --name ir-1 --yes --no-join
```

هیچ Join commandی ساخته نمی‌شود و فایروالی که setup اعمال می‌کند از همان اول پورت کنترل را به Nodeها محدود می‌کند. خروجی `--json` در این حالت فیلد `join` ندارد و `"join_window": false` دارد. `--no-join` فقط برای راه‌اندازی Hub است (با `--role node` خطای `DEY-C013` می‌دهد).

## ۲. اجرای آن روی Node

روی سرور خارج با کاربر root خط را paste کنید. اگر می‌خواهید شناسه Node را خودتان انتخاب کنید، `--name` را به آخر خط اضافه کنید:

```bash
bash <(curl -fsSL https://github.com/localroot4/DeyRoute/releases/download/v1.0.0/install.sh) join 'dey://TOKEN@5.6.7.8:44433#sha256:…' --version 1.0.0 --name de-1
```

اگر `deyroute` از قبل روی Node نصب است، شکل کوتاه هم کار می‌کند:

```bash
deyroute join 'dey://TOKEN@5.6.7.8:44433#sha256:…' --name de-1
```

Node روی ترمینال فقط یک سؤال می‌پرسد — اینکه پروفایل کرنل balanced اعمال شود یا نه (Enter یعنی بله) — و بعد مراحل را نشان می‌دهد؛ بدون ترمینال (اسکریپت یا پنل) پروفایل balanced را اعمال می‌کند. اگر Hub از تنظیم خودکار استفاده کند (`deyroute optimize auto`)، به محض آنلاین شدن Node آن را هم به همان شکل تنظیم می‌کند و در `deyroute optimize status` نشانش می‌دهد؛ [تنظیم خودکار](tuning.md) را ببینید.

```text
  ✔ Read join link
  ✔ Create node key
  ✔ Join hub
  ✔ Save certificates
  ✔ Apply kernel settings
  ✔ Write /etc/deyroute/config.yaml
  ✔ Install and start service

Node de-1 joined hub ir-1; it appears on the hub dashboard shortly
```

`--sysctl` بدون سؤال انتخاب می‌کند: `balanced` (پیش‌فرض)، `auto` (برنامهٔ خودکار خود این سرور) یا `off` (هیچ چیزی در `/etc/sysctl.d` نوشته نمی‌شود و هیچ مقدار کرنلی عوض نمی‌شود). هر پروفایل بازهٔ کنترل بک‌اندها یعنی `30000-31999` را در `net.ipv4.ip_local_reserved_ports` رزرو می‌کند تا هیچ اتصال خروجی پورتی را که یک ترنسپورت لازم دارد نگیرد. `--reserve-ports` پورت‌های سرویس‌های خود این سرور را اضافه می‌کند: فهرستی از پورت‌ها و بازه‌ها با کاما (`443,8443,20000-20999`)، قابل تکرار، حداکثر ۶۴ مورد، و دست‌کم ۱۰۲۴ پورت از پورت‌های موقت `10240-65535` باید آزاد بماند. رزروهایی که از قبل هست می‌مانند؛ `deyroute optimize revert` و `deyroute uninstall` فقط موردهای خود deyroute را برمی‌دارند.

```bash
deyroute join 'dey://TOKEN@5.6.7.8:44433#sha256:…' --name de-1 --sysctl balanced --reserve-ports 443,8443
deyroute join 'dey://TOKEN@5.6.7.8:44433#sha256:…' --name de-1 --sysctl off
```

`--sysctl off`، مثل جواب «نه» به سؤال، تنظیم Hub را هم از این Node دور نگه می‌دارد: Node دستورهای `optimize apply` و `optimize auto` از Hub را با `DEY-N052` رد می‌کند (برگرداندن به `off` همچنان اجرا می‌شود). برای اینکه Hub بعداً آن را تنظیم کند، روی Node دستور `rm /var/lib/deyroute/hub-tuning-off` را اجرا کنید و بعد روی Hub پروفایلی را که `deyroute optimize status` نشان می‌دهد دوباره اعمال کنید (روی Hub با پروفایل auto دستور `deyroute optimize auto`، وگرنه `deyroute optimize apply --profile <همان پروفایل>`). Nodeهایی که با نسخهٔ قدیمی‌تر Join کرده‌اند مثل قبل از Hub پیروی می‌کنند. نصب‌کننده `--sysctl` و `--reserve-ports` را منتقل نمی‌کند: با `install.sh --no-setup` نصب کنید و بعد `deyroute join` را با آن‌ها اجرا کنید.

شناسه Node از `--name` ساخته می‌شود (حروف کوچک انگلیسی، عدد و `-`، بین ۲ تا ۳۲ حرف، مثل `de-1`) و اگر `--name` ندهید، از نام میزبان (hostname). شناسه بعداً عوض نمی‌شود، ولی نام نمایشی عوض می‌شود: `deyroute node rename de-1 "Germany 1"`.

## ۳. بررسی روی Hub

```bash
deyroute node list
deyroute node test de-1
```

`node list` همه Nodeها را با وضعیت، تأخیر کانال کنترل، نسخه و مصرف منابع نشان می‌دهد و زیر جدول آخرین خطایی را که agent هر Node گزارش کرده می‌آورد (مثلاً `Last error on de-1: DEY-B003 …`؛ در منو `3) Nodes` ← `2) List` همین را با عنوان `Last error` نشان می‌دهد). `node test` تأخیر کنترل را اندازه می‌گیرد، UDP بین Hub و Node را تست می‌کند (`UDP ok` یا `blocked`؛ اگر بسته باشد ترنسپورت‌هایی که UDP لازم دارند برای این Node کنار گذاشته می‌شوند) و اطلاعات سیستم Node را چاپ می‌کند: سیستم‌عامل، kernel، تعداد CPU، `Memory: 3.8 GiB`، `Uptime: 10d 00:02` و نسخه deyroute (`3) Nodes` ← `5) Test` در منو همین را نشان می‌دهد). در داشبورد (`deyroute status`، یا `1) Dashboard (live)` در منو) هم Node زیر NODES دیده می‌شود.

قدم بعدی: [اولین تانل](first-tunnel.md).

## هنگام Join چه اتفاقی می‌افتد

۱. Node جفت‌کلید خودش (Ed25519) را می‌سازد و درخواست گواهی را همراه توکن به پورت کنترل Hub می‌فرستد.

۲. Node گواهی CA سرور Hub را با اثرانگشتی (fingerprint) که داخل لینک است مقایسه می‌کند و به هیچ چیز دیگری اعتماد نمی‌کند. اگر فرق داشته باشد، Join با `DEY-N002` متوقف می‌شود.

۳. Hub توکن را بررسی می‌کند (۳۲ بایت تصادفی، یک‌بارمصرف، که بلافاصله بعد از مصرف پاک می‌شود)، با CA داخلی خودش برای Node یک گواهی ۱۰ ساله صادر می‌کند و IP سرور Node را به مجموعه `@nodes` فایروال اضافه می‌کند.

۴. Node گواهی و `config.yaml` خودش را می‌نویسد، `deyroute-node.service` را روشن می‌کند و یک اتصال خروجی دائمی به Hub نگه می‌دارد (اگر قطع شود، با فاصله ۱ تا ۳۰ ثانیه دوباره وصل می‌شود). هر ۵ ثانیه heartbeat می‌فرستد و Hub اگر ۱۵ ثانیه چیزی نگیرد، Node را offline حساب می‌کند.

پورت کنترل در حالت عادی فقط Nodeهای شناخته‌شده را می‌پذیرد. تا وقتی یک توکن Join مصرف‌نشده وجود دارد، برای همه باز است تا Node جدید بتواند به آن برسد. اگر از یک IP در یک ساعت بیش از ۵ تلاش ناموفق برای Join شود، آن IP یک ساعت بلاک می‌شود (`DEY-N007`).

## وقتی IP سرور Node عوض می‌شود

لازم نیست کاری بکنید. Node با گواهی خودش از IP جدید دوباره وصل می‌شود؛ Hub آن را می‌پذیرد، IP جدید را در `@nodes` می‌گذارد و رویداد `node_ip_changed` را ثبت می‌کند (`deyroute events`).

اگر آدرس **Hub** عوض شود، باید به Nodeها خبر داد: صفحه [جابه‌جایی Hub](hub-move.md).

## Node را از طریق IPv6 وصل نکنید

همه Nodeها را روی `hub.public_ip` سرور Hub نگه دارید. اگر این آدرس IPv4 است، Node را به آدرس IPv6 سرور Hub وصل نکنید (`deyroute node set-hub [IPv6]:44433`) و برای دور زدن این محدودیت هم `hub.public_ip` را به یک آدرس IPv6 عوض نکنید. IPv6 بین Hub و Node پشتیبانی نمی‌شود: در این حالت فایروال Hub آن Node را فقط از آدرس IPv6 جدیدش می‌پذیرد، در حالی که ترنسپورت‌هایی که در آن‌ها Node به Hub وصل می‌شود (Backhaul، rathole، FRP، Waterwall، gost، chisel) هنوز از آدرس IPv4 سرور Node به `hub.public_ip` می‌روند و دور انداخته می‌شوند.

اگر این اتفاق افتاده باشد، رویداد `node_ip_changed` (`deyroute events`؛ و تلگرام، اگر این رویداد را انتخاب کرده باشید) و `hub.log` آن را می‌گویند و دستور برگشت را هم نام می‌برند، مثلاً:

```text
node de-1 public IP changed from 1.2.3.4 to 2001:db8::7; IPv6 between hub and node is not supported yet; to go back, run on the node: deyroute node set-hub 5.6.7.8:44433 (…)
```

همان دستور را روی Node اجرا کنید. وقتی Node به IPv4 برگشت، یک رویداد `node_ip_changed` دیگر می‌گوید که فایروال Hub دوباره آن ترنسپورت‌ها را می‌پذیرد. این راهنما وقتی نشان داده نمی‌شود که deyroute فایروال را مدیریت نمی‌کند (`security.firewall_managed: false`) یا Node از طریق [Front کلودفلر](front.md) وصل می‌شود.

## نسخه ناسازگار

Hub و Node باید نسخه major.minor یکسان داشته باشند (مثلاً 1.0.x با 1.0.x). Nodeی که نسخه دیگری دارد وصل می‌شود، در `deyroute node list` با `(incompatible)` نشان داده می‌شود و تا آپدیت نشود هیچ دستوری اجرا نمی‌کند (`DEY-N004`). Join command خودش نسخه Hub را تعیین می‌کند، پس این وضعیت معمولاً فقط بعد از آپدیت یک طرف پیش می‌آید. برای رفعش هر دو را به یک نسخه برسانید:

- روی Hub: `deyroute update` (Nodeها دنبال Hub می‌آیند)، یا
- روی Node: نصاب را با نسخه Hub دوباره بزنید (ارتقا در جا، تنظیمات دست نمی‌خورد):

```bash
bash <(curl -fsSL https://github.com/localroot4/DeyRoute/releases/download/v1.0.0/install.sh) --version 1.0.0
```

`deyroute version` نسخه هر سرور را چاپ می‌کند.

## حذف یا Join دوباره Node

```bash
deyroute node remove nl-1
```

این دستور همه ترنسپورت‌های تانل روی آن Node را متوقف می‌کند (تانل‌هایش روی Nodeهای دیگرشان ادامه می‌دهند)، گواهی Node را باطل می‌کند و IP آن را از فایروال برمی‌دارد. وقتی حالت front (CDN) روشن است، تانل‌های آن Node که از front عبور می‌کنند توکن backend تازه می‌گیرند تا سرور حذف‌شده نتواند از توکن قدیمی استفاده کند؛ این تانل‌ها یک بار ری‌استارت می‌شوند. تانلی که فقط همین Node را دارد باید اول یک Node دیگر بگیرد (`deyroute tunnel backup add <tunnel> --node <id>`) یا حذف شود؛ وگرنه حذف با `DEY-C008` رد می‌شود. برای تأیید باید `yes` تایپ کنید (در اسکریپت: `--yes`). خود سرور Node پاک نمی‌شود: برای حذف deyroute از آن، روی خود Node بزنید `deyroute uninstall`.

برای Join دوباره یک سرور (مثلاً به یک Hub دیگر)، اول روی آن `deyroute uninstall` بزنید و بعد یک Join command تازه. اگر روی Hub از قبل Nodeی با همین شناسه باشد، یا اول آن را روی Hub حذف کنید یا با `--name` شناسه دیگری بدهید (`DEY-N010`).

## خطاهای Join

| کد | معنی | چه کنیم |
| --- | --- | --- |
| `DEY-N001` | توکن نامعتبر یا منقضی | دستور تازه بسازید: `deyroute node join-command` |
| `DEY-N002` | اثرانگشت CA سرور Hub نمی‌خواند | دستور را دوباره از Hub کپی کنید، ویرایشش نکنید، آدرس را چک کنید |
| `DEY-N006` | لینک ناقص است | کل خط را دوباره کپی کنید |
| `DEY-N007` | تلاش ناموفق زیاد از این IP | یک ساعت صبر کنید و با دستور تازه امتحان کنید |
| `DEY-N009` | Hub در دسترس نیست | روشن بودن Hub و دسترسی Node به `HUB_IP:44433` را چک کنید (فایروال پنل سرور) |
| `DEY-N010` | Nodeی با این شناسه هست | `--name` با شناسه دیگر، یا `deyroute node remove <id>` روی Hub |
| `DEY-N020` | جواب Hub قابل استفاده نیست | هر دو سرور هم‌نسخه شوند، بعد دستور Join تازه |
| `DEY-I013` | این سرور قبلاً راه‌اندازی شده | اول `deyroute uninstall` |

کدهای بیشتر: [عیب‌یابی](troubleshooting.md) و [ERRORS.md](../ERRORS.md).

</div>
