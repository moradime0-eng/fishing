# PhishGuard

PhishGuard یک پروژه کوچک دانشگاهی برای نمایش چرخه کامل **شبیه‌سازی حمله فیشینگ، تشخیص، توضیح و مسدودسازی** است. همه‌چیز محلی و آموزشی است: Python 3، Flask، SQLite، scikit-learn و HTML/CSS؛ بدون API پولی، سرویس ایمیل، SMS یا فراخوانی URL پیام.

> **هشدار ایمنی:** سازمان‌ها، فرستنده‌ها و دامنه‌های داده فقط خیالی و در دامنه‌های رزرو شده `.example` و `.test` هستند. IPهای نمونه نیز از رنج‌های مستند RFC 5737/RFC 3849 انتخاب شده‌اند. هیچ پیامی به گیرنده واقعی فرستاده نمی‌شود و هیچ لینکی از پیام باز نمی‌شود.

## قابلیت‌ها

- تولید **600 پیام labeled** فارسی و انگلیسی با wording متنوع؛ شامل پیام‌های مشروع فوری، راهنمای رمز عبور، OTP و پیوست PDF بی‌خطر.
- لایه Rules با دلیل‌های فارسی: mismatch دامنه فرستنده/لینک، کاراکترهای lookalike، IP در URL، فوریت، درخواست رمز/OTP، پیوست خطرناک، فرستنده نامعتبر و دامنه مسدود.
- لایه ML با TF-IDF (word و character n-gram) و Logistic Regression.
- خروجی مشترک: امتیاز خطر 0–100، verdict (`safe` / `suspicious` / `phishing`) و دلیل‌های readable فارسی.
- Blocker با قرنطینه، غیرفعال‌سازی لینک، هشدار مشکوک، فهرست دامنه و آزادسازی false positive.
- داشبورد فارسی RTL با ساختار قدم‌به‌قدم برای ارائه: معرفی یک‌خطی پروژه، مسیر چهارقدمی (ساخت پیام ← تشخیص ← توضیح ← اقدام)، کارت‌های آمار قابل‌کلیک، بنر نتیجهٔ «در یک جمله»، امتیاز خطر با نوار مناطق امن/مشکوک/فیشینگ (آستانه‌های ۳۰ و ۶۵)، دکمه‌های مثال آماده برای آزمایش سریع، صندوق ورودی، قرنطینه، فهرست مسدودی و نمودارهای CSS بدون وابستگی خارجی.
- صفحهٔ «راهنمای ارائه» (`/guide`) با متن آمادهٔ صحبت‌کردن برای دمو ۵ دقیقه‌ای، معماری در یک نگاه و پاسخ سؤال‌های احتمالی ارزیاب.
- ارزیابی گروهی و گزارش metrics و confusion matrix برای Rules، ML و Combined.

## راه‌اندازی سریع

Python 3.10 یا جدیدتر لازم است.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

# تولید JSON اختیاری (در instance/ ذخیره می‌شود، نه در Git)
python -m phishguard generate

# اجرای آزمون‌ها
pytest

# اجرای سرور محلی
python -m phishguard serve
```

سپس `http://127.0.0.1:5000` را در مرورگر باز کنید. برای اجرای مستقیم نیز:

```bash
flask --app phishguard.app run --host 127.0.0.1 --port 5000
# یا
python app.py
```

پایگاه داده پیش‌فرض `instance/phishguard.db` است. با حذف فقط این فایل و راه‌اندازی دوباره، دموی اولیه بازسازی می‌شود. برای تست isolated، `DATABASE` را در `create_app` به مسیر موقت تغییر دهید.

## معماری

```text
+----------------------+       HTTP محلی       +---------------------------+
|  Browser (Fa / RTL)  | <------------------- |  Flask routes / templates |
+----------+-----------+                      +-------------+-------------+
           |                                                |
           |  فقط فرم‌ها و Actionهای local                  |
           v                                                v
+----------------------+                      +---------------------------+
|  Simulator           |                      |  Detector                 |
|  600 synthetic rows  |                      |  Rules + TF-IDF + LR      |
|  reserved domains    |                      |  risk / verdict / reasons |
+----------+-----------+                      +-------------+-------------+
           |                                                |
           +----------------------+-------------------------+
                                  v
                       +----------------------+
                       |  Blocker policy      |
                       | quarantine / warn /  |
                       | release / blocklist  |
                       +----------+-----------+
                                  v
                       +----------------------+
                       |  SQLite              |
                       | messages, detections,|
                       | domain_blocklist,    |
                       | simulation_events    |
                       +----------------------+

Message URLs are parsed as text only. They are never anchors in the UI and are
never requested by Flask, the detector, the blocker, or JavaScript.
```

### ساختار پروژه

```text
phishguard/
  simulator.py      # قالب‌ها، داده labeled و parser متن چسبانده‌شده
  detector.py       # Rules، TF-IDF/Logistic Regression و فیوژن امتیاز
  blocker.py        # سیاست قرنطینه، هشدار، release و blocklist
  database.py       # schema و عملیات SQLite
  evaluation.py     # split گروهی، metrics و گزارش JSON
  app.py            # factory Flask و routeها
templates/          # داشبورد فارسی RTL و صفحه ورود شبیه‌سازی
static/             # CSS و JavaScript کاملاً محلی
tests/              # آزمون detector، simulator، blocker و web safety
docs/               # گزارش ارزیابی و جزئیات آن
```

## detector و blocker

### Rules

وزن‌های ثابت و قابل بازبینی در `phishguard/detector.py` تعریف شده‌اند. پیام مشروع فوری فقط ممکن است سیگنال `urgency` بگیرد و به‌تنهایی phishing نشود. جمله‌های آموزشی مانند «هرگز رمز عبور خود را به اشتراک نگذارید» به‌عنوان request تلقی نمی‌شوند.

### ML

`MLDetector` تنها از محتوای پیام (sender، subject، body، link و attachment) استفاده می‌کند؛ label یا metadata ارزیابی وارد features نمی‌شود. برای دموی تعاملی و ارزیابی منصفانه، مدل یک‌بار روی partition train آموزش می‌بیند؛ partition test فقط برای اندازه‌گیری استفاده می‌شود.

### Blocker

- `phishing` → وضعیت `quarantine` و `link_enabled=false`؛ میزبان‌های غیرمعتبر به blocklist اضافه می‌شوند.
- `suspicious` → ماندگاری در inbox همراه با warning و غیرفعال‌سازی لینک.
- `safe` → inbox بدون warning.
- آزادسازی false positive وضعیت پیام را به inbox برمی‌گرداند، اما مسدودی دامنه را خودکار حذف نمی‌کند؛ کاربر می‌تواند جداگانه آن را unblock کند.
- همه لینک‌های پیام در UI به‌صورت متن غیرقابل کلیک نمایش داده می‌شوند، حتی اگر state پیام safe باشد.

## امنیت صفحه ورود شبیه‌سازی

صفحه `/simulation/login` به‌روشنی «شبیه‌سازی» است. inputها خارج از فرم قرار دارند و `name` ندارند. فرم فقط یک دکمه submit دارد و body خالی POST می‌کند. JavaScript هم هیچ input یا FormData نمی‌خواند؛ سرور `/simulation/submit` هیچ `request.form` یا `request.data` نمی‌خواند و فقط یک `simulation_events` ثبت می‌کند. بنابراین حتی بدون JavaScript نیز مقادیر typed ارسال نمی‌شوند. از وارد کردن رمز واقعی خودداری کنید.

## ارزیابی

فرمان کامل:

```bash
python -m phishguard evaluate --output docs/evaluation_report.json
```

خلاصه نتایج اجرا شده در [docs/evaluation.md](docs/evaluation.md) و JSON کامل در [docs/evaluation_report.json](docs/evaluation_report.json) آمده است. تقسیم بر اساس گروه سناریو انجام می‌شود تا near-duplicate templateها در train و test نباشند. metrics باینری با کلاس مثبت `phishing` محاسبه شده و `suspicious` برای این محاسبه منفی است؛ شمارش سه verdict نیز در JSON موجود است.

## اسکریپت دمو ۵ دقیقه‌ای

1. **۰:۰۰–۰:۳۰ — شروع:** داشبورد را باز کنید و notice محلی بودن را نشان دهید.
2. **۰:۳۰–۱:۳۰ — حمله:** زبان فارسی یا انگلیسی را انتخاب و «تولید و تحویل پیام» را بزنید. صفحه جزئیات، امتیاز و verdict را باز کنید.
3. **۱:۳۰–۲:۳۰ — توضیح:** دلیل‌های فارسی، سیگنال Rules و امتیاز ML را بخوانید. اگر phishing بود، وضعیت قرنطینه، غیرفعال بودن لینک و اضافه شدن دامنه به blocklist را نشان دهید.
4. **۲:۳۰–۳:۳۰ — hard case:** در فرم آزمایش، یک پیام مشروع فوری مانند «Urgent: library books are due today» را بچسبانید و نتیجه safe/suspicious را مقایسه کنید. سپس یک پیام با درخواست رمز و دامنه `evil.test` را آزمایش کنید.
5. **۳:۳۰–۴:۱۵ — simulation login:** صفحه ورود شبیه‌سازی را باز کنید، فقط مقادیر نمایشی غیرواقعی وارد کنید و submit را بزنید. شمارنده رویداد افزایش می‌یابد، اما هیچ credential ذخیره یا transmit نمی‌شود.
6. **۴:۱۵–۵:۰۰ — release و ارزیابی:** یک پیام قرنطینه را آزاد کنید، در صورت نیاز دامنه را unblock کنید و `pytest` را اجرا کنید. در پایان محدودیت synthetic بودن نتایج را یادآوری کنید.

## محدودیت‌ها

- نتایج فقط synthetic هستند و نباید به عنوان benchmark امنیت واقعی استفاده شوند.
- قالب‌ها و واژگان محدود به این پروژه‌اند؛ پوشش زبان، لهجه، زبان طبیعی و حملات جدید واقعی را ثابت نمی‌کنند.
- Rules وزن‌های دستی و ML یک مدل کوچک است؛ هیچ‌کدام جایگزین gateway ایمیل یا EDR تولیدی نیستند.
- Split گروهی سخت‌تر از split تصادفی است و ممکن است generalization به قالب‌های کاملاً جدید را بهتر بسنجد، اما همچنان محدود به همین داده است.
- متن آزمایش چسبانده‌شده در SQLite ذخیره نمی‌شود؛ پیام‌های تولیدشده synthetic برای نمایش جزئیات ذخیره می‌شوند.
- Blocklist یک مکانیسم آموزشی ساده است و release/message audit برای محیط production کافی نیست.
- هیچ ارسال ایمیل/SMS، fetch URL، credential harvesting یا ارتباط با سرویس خارجی وجود ندارد.
